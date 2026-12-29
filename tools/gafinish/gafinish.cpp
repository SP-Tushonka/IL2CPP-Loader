#define _CRT_SECURE_NO_WARNINGS
// gafinish runs GameAssembly's own metadata loader offline, so the container never has to be
// reversed, and writes the buffer it leaves behind.
//
//   gafinish <game dir> <value hex> [-o finished.bin]
//
// `value hex` is the body of the build's /client/metadata answer, which the loader normally fetches
// and which carries the bytes the packer took out of the image. Only the packed path needs it, and
// only -offsets needs that. The bytes themselves are solved from the file, see the README.
//
// GameAssembly must already be decrypted, see gadec. Three calls are detoured so nothing touches
// the disk or the network: the two file steps hand back a copy of the packed metadata, and the
// fetch hands back the captured value.
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include <filesystem>

#include "../../dll/build_profile.h"
#include "../../src/gareg.h"
#include "../../src/packed.h"

namespace {

// RVAs on 1.3.5.1.48982. The init is the only function calling both routines that reference the
// "global-metadata.dat" string, and the rest are read out of its call sequence. A point revision
// shifts this whole region by one constant, so each RVA carries over by adding that shift and
// checking the .pdata entry at the result keeps its exact byte size.
// The metadata loader init.
constexpr DWORD kInitRva = 0x5FA6C0;
// Returns non zero on failure.
constexpr DWORD kOpenRva = 0x5FE670;
// Returns the packed buffer and writes its size plus the hash the sub key is picked with.
constexpr DWORD kReadRva = 0x5FEA90;
// POSTs /client/metadata and fills a vector<uint8_t>.
constexpr DWORD kFetchRva = 0x5FB460;
// il2cpp's own allocator and its free. Both are sent to the CRT because the runtime's heap is only
// set up by il2cpp_init, and the keystream step asks it for a buffer the size of the whole image.
constexpr DWORD kAllocRva = 0x5D61E0;
constexpr DWORD kFreeRva = 0x5E9760;
// Where the init leaves the finished buffer, which is the global the loader reads.
constexpr DWORD kBufferGlobal = loader::kMetadataBufferRva;
// The two insertion workers. Each takes a vector of offsets and a vector of bytes, shifts the buffer
// right one byte at every offset and drops a byte of the value in. Logging the offsets is the point
// of the exercise, they cannot be derived from the file.
constexpr DWORD kInsertARva = 0x5FB790;
constexpr DWORD kInsertBRva = 0x5FB830;

// The init reads Il2CppMetadataRegistration::typesCount to choose the index widths, and in a process
// that never ran il2cpp_init the global holding that pointer is null. Found by its code shape rather
// than its address: `mov rax, [rip+global]` followed by `mov r8d, [rax+30h]`.
uint8_t** find_registration_slot(uint8_t* module) {
	uint8_t* init = module + kInitRva;
	for (size_t i = 0; i < 0x800; ++i) {
		if (init[i] != 0x48 || init[i + 1] != 0x8B || init[i + 2] != 0x05)
			continue;
		if (init[i + 7] != 0x44 || init[i + 8] != 0x8B || init[i + 9] != 0x40 || init[i + 10] != 0x30)
			continue;

		int32_t disp;
		memcpy(&disp, init + i + 3, 4);
		return (uint8_t**)(init + i + 7 + disp);
	}
	return nullptr;
}

uint8_t* g_module = nullptr;
std::vector<uint8_t> g_packed;
std::vector<uint8_t> g_value;
// The section table solved out of the shipped file, empty when the client already holds a stock
// image. A stock image never asks for the lifted bytes.
std::vector<uint8_t> g_header;
uint8_t* g_buffer = nullptr;
size_t g_buffer_size = 0;
size_t g_answer_size = 0;

void* (*real_alloc)(size_t) = nullptr;

bool read_file(const std::wstring& path, std::vector<uint8_t>& out) {
	FILE* f = _wfopen(path.c_str(), L"rb");
	if (!f)
		return false;
	fseek(f, 0, SEEK_END);
	const long n = ftell(f);
	fseek(f, 0, SEEK_SET);
	out.resize((size_t)n);
	const bool ok = fread(out.data(), 1, (size_t)n, f) == (size_t)n;
	fclose(f);
	return ok;
}

bool write_bytes(uint8_t* at, const void* bytes, size_t n) {
	DWORD old = 0;
	if (!VirtualProtect(at, n, PAGE_EXECUTE_READWRITE, &old))
		return false;
	memcpy(at, bytes, n);
	VirtualProtect(at, n, old, &old);
	FlushInstructionCache(GetCurrentProcess(), at, n);
	return true;
}

uint8_t* g_patched_module = nullptr;

// The same edit the proxy makes, so a stock image can be run through the client's own init here
// before it is ever run in the game. See dll/metadata.cpp.
extern "C" void fix_header() {
	uint8_t* buf = *(uint8_t**)(g_patched_module + loader::kMetadataBufferRva);
	if (!buf)
		return;
	memmove(buf + packed::kTableAt, buf + 8, packed::kSectionCount * 12);
	const uint32_t at = packed::kHeaderSize, length = 20, one = 1;
	memcpy(buf, &at, 4);
	memcpy(buf + 4, &length, 4);
	memcpy(buf + 8, &one, 4);
	wprintf(L"patch   section table moved to %d for the client\n", packed::kTableAt);
}

// Stops the decode and leaves the field order canonical, which is what the proxy does for a stock
// image. Proving it here means never guessing at it in process.
bool install_passthrough(uint8_t* module) {
	g_patched_module = module;

	uint8_t entry[17] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD0, 0xE9, 0, 0, 0, 0};
	void* target = (void*)&fix_header;
	memcpy(entry + 2, &target, 8);
	const int32_t over = (int32_t)(loader::kGateEndRva - (loader::kStage1CallRva + sizeof entry));
	memcpy(entry + 13, &over, 4);

	const uint8_t nop5[5] = {0x90, 0x90, 0x90, 0x90, 0x90};
	const uint8_t ok5[5] = {0xB0, 0x01, 0x90, 0x90, 0x90};
	const uint8_t ret1[1] = {0xC3};

	return write_bytes(module + loader::kStage1CallRva, entry, sizeof entry) &&
	       write_bytes(module + loader::kFetchCallRva, ok5, sizeof ok5) &&
	       write_bytes(module + loader::kStage2CallRva, nop5, sizeof nop5) &&
	       write_bytes(module + loader::kInsertCallRva, nop5, sizeof nop5) &&
	       write_bytes(module + loader::kFieldShuffleRva, ret1, sizeof ret1);
}

bool install_jump(uint8_t* at, void* target) {
	uint8_t stub[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
	memcpy(stub + 2, &target, 8);

	DWORD old = 0;
	if (!VirtualProtect(at, sizeof stub, PAGE_EXECUTE_READWRITE, &old))
		return false;
	memcpy(at, stub, sizeof stub);
	VirtualProtect(at, sizeof stub, old, &old);
	FlushInstructionCache(GetCurrentProcess(), at, sizeof stub);
	return true;
}

int64_t __fastcall fake_open() {
	return 0;
}

void* __fastcall fake_alloc(size_t size) {
	return malloc(size ? size : 1);
}

// Nothing is given back, the process ends first.
int64_t __fastcall fake_free(int64_t /*a1*/, void* /*block*/, int64_t /*a3*/) {
	return 0;
}

// The loader asks for the file, gets our copy with room for the bytes the insertion step adds. The
// size is a qword out param, a 32 bit write leaves the high half as stack garbage and every later
// length comes out astronomical.
uint8_t* __fastcall fake_read(int64_t /*a1*/, uint64_t* size, uint32_t* hash) {
	g_buffer_size = g_packed.size() + 0x1000;
	g_buffer = (uint8_t*)VirtualAlloc(nullptr, g_buffer_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (!g_buffer)
		return nullptr;

	memcpy(g_buffer, g_packed.data(), g_packed.size());
	if (size)
		*size = g_packed.size();

	// Only the sub key is derived from this, and the captured answer already fixes that choice.
	if (hash)
		*hash = 0;

	wprintf(L"read    handed the loader %zu bytes at %p\n", g_packed.size(), (void*)g_buffer);
	return g_buffer;
}

// The vector the loader expects is {begin, end, capacity}, allocated the way the game allocates.
char __fastcall fake_fetch(void* version, uint32_t seed, uint32_t pick, uint8_t** out) {
	wprintf(L"fetch   version arg %p, seed %u, pick %u\n", version, seed, pick);

	// With no value on the command line the loader gets the one solved out of the shipped file,
	// which is the check that the solve and the sampler agree with this client.
	uint8_t own[packed::kMaxAnswer];
	const uint8_t* src = g_value.data();
	size_t count = g_value.size();
	if (g_value.empty()) {
		if (g_header.empty()) {
			fwprintf(stderr, L"the shipped file is not packed, so pass the value on the command line\n");
			return 0;
		}
		int at[packed::kMaxAnswer];
		count = packed::positions(seed, at, (uint32_t)sizeof own);
		if (count == 0)
			return 0;
		for (size_t i = 0; i < count; ++i)
			own[i] = g_header[at[i]];
		src = own;
	}

	uint8_t* block = (uint8_t*)malloc(count);
	if (!block)
		return 0;

	memcpy(block, src, count);
	out[0] = block;
	out[1] = block + count;
	out[2] = block + count;
	g_answer_size = count;

	wprintf(L"fetch   handed the loader %zu bytes%s\n", count,
	        g_value.empty() ? L" from the solved header" : L" from the command line");
	return 1;
}

void report_insertion(const char* which, int32_t* offsets, size_t count, const uint8_t* bytes) {
	wprintf(L"insert  %hs: %zu offsets\n", which, count);
	for (size_t i = 0; i < count; ++i)
		wprintf(L"   %3zu  offset %10d  byte 0x%02X\n", i, offsets[i], bytes[i]);
}

// Stubbing the workers out leaves the header as the packer left it, so they only get detoured when
// the run is about collecting offsets.
bool g_stub_insertion = false;
bool g_passthrough = false;

// The read stub reports a zero hash, and the hash is what picks the sub key the value is keyed to.
// Letting the loader open the file itself gets the real one.
bool g_stub_io = true;

uint64_t __fastcall fake_insert_a(uint64_t* offsets, uint64_t* bytes) {
	const size_t count = (size_t)((offsets[1] - offsets[0]) / 4);
	report_insertion("worker A", (int32_t*)offsets[0], count, (const uint8_t*)bytes[0]);
	return count;
}

uint64_t __fastcall fake_insert_b(uint64_t* offsets, uint64_t* bytes, int64_t /*a3*/) {
	const size_t count = (size_t)((offsets[1] - offsets[0]) / 4);
	report_insertion("worker B", (int32_t*)offsets[0], count, (const uint8_t*)bytes[0]);
	return count;
}

void* g_fault_at = nullptr;

// First chance log only, so the loader's own handlers still see everything. It shows which step
// threw when the init gives up.
LONG CALLBACK trace_exceptions(EXCEPTION_POINTERS* info) {
	static int seen = 0;
	if (seen++ < 4) {
		wprintf(L"        exception 0x%08lX, GameAssembly frames:", info->ExceptionRecord->ExceptionCode);

		auto* sp = (uint64_t*)info->ContextRecord->Rsp;
		int shown = 0;
		for (int i = 0; i < 4096 && shown < 40; ++i) {
			const uint64_t v = sp[i];
			if (v <= (uint64_t)g_module || v >= (uint64_t)g_module + 0x8000000)
				continue;
			wprintf(L" 0x%llX", (unsigned long long)(v - (uint64_t)g_module));
			++shown;
		}
		wprintf(L"\n");
	}
	return EXCEPTION_CONTINUE_SEARCH;
}

// The loader throws and catches C++ exceptions internally, so only a hard fault is ours to report.
int record_fault(EXCEPTION_POINTERS* info) {
	const DWORD code = info->ExceptionRecord->ExceptionCode;
	if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_ILLEGAL_INSTRUCTION &&
	    code != EXCEPTION_PRIV_INSTRUCTION && code != EXCEPTION_IN_PAGE_ERROR)
		return EXCEPTION_CONTINUE_SEARCH;

	g_fault_at = info->ExceptionRecord->ExceptionAddress;
	return EXCEPTION_EXECUTE_HANDLER;
}

int call_init(uint8_t* module) {
	auto init = (char(__fastcall*)(int64_t, int64_t))(module + kInitRva);
	__try {
		return init(0, 0);
	} __except (record_fault(GetExceptionInformation())) {
		fwprintf(stderr, L"init raised 0x%08lX at GameAssembly+0x%llX\n", GetExceptionCode(),
		         (unsigned long long)((uint8_t*)g_fault_at - module));
		return -1;
	}
}

} // namespace

int wmain(int argc, wchar_t** argv) {
	std::wstring dir, hex, out;
	for (int i = 1; i < argc; ++i) {
		if (!wcscmp(argv[i], L"-o") && i + 1 < argc)
			out = argv[++i];
		else if (!wcscmp(argv[i], L"-offsets"))
			g_stub_insertion = true;
		else if (!wcscmp(argv[i], L"-realio"))
			g_stub_io = false;
		else if (!wcscmp(argv[i], L"-passthrough"))
			g_passthrough = true;
		else if (argv[i][0] == L'-')
			continue;
		else if (dir.empty())
			dir = argv[i];
		else
			hex = argv[i];
	}
	if (dir.empty()) {
		fwprintf(stderr, L"usage: gafinish <game dir> [value hex] [-realio] [-offsets] [-passthrough] "
		                 L"[-o finished.bin]\n");
		return 2;
	}
	setvbuf(stdout, nullptr, _IONBF, 0);
	setvbuf(stderr, nullptr, _IONBF, 0);

	while (!dir.empty() && (dir.back() == L'\\' || dir.back() == L'/'))
		dir.pop_back();
	if (out.empty())
		out = L"finished.bin";
	// Loading the client can change the process working directory. Resolve both paths first.
	dir = std::filesystem::absolute(dir).wstring();
	out = std::filesystem::absolute(out).wstring();

	if (hex.size() % 2 != 0) {
		fwprintf(stderr, L"the value must be an even number of hex digits\n");
		return 2;
	}
	for (size_t i = 0; i + 1 < hex.size(); i += 2) {
		const auto nibble = [](wchar_t c) -> int {
			if (c >= L'0' && c <= L'9')
				return c - L'0';
			if (c >= L'a' && c <= L'f')
				return c - L'a' + 10;
			if (c >= L'A' && c <= L'F')
				return c - L'A' + 10;
			return -1;
		};
		const int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
		if (hi < 0 || lo < 0) {
			fwprintf(stderr, L"the value is not hex\n");
			return 2;
		}
		g_value.push_back((uint8_t)(hi * 16 + lo));
	}

	const std::wstring meta = dir + L"\\EscapeFromTarkov_Data\\il2cpp_data\\Metadata\\global-metadata.dat";
	if (!read_file(meta, g_packed)) {
		fwprintf(stderr, L"cannot read %s\n", meta.c_str());
		return 1;
	}
	wprintf(L"input   %s (%zu bytes), value %zu bytes\n", meta.c_str(), g_packed.size(), g_value.size());
	g_buffer_size = g_packed.size() + 0x1000;

	if (packed::is_packed(g_packed.data(), g_packed.size())) {
		std::vector<uint8_t> copy = g_packed;
		packed::Decoded decoded;
		if (!packed::decode(copy, decoded)) {
			fwprintf(stderr, L"the shipped file did not decode\n");
			return 1;
		}
		g_header.assign(decoded.header, decoded.header + packed::kHeaderSize);
		wprintf(L"solved  the section table of build %hs from the shipped file\n", decoded.version.c_str());
	}

	SetDllDirectoryW(dir.c_str());
	HMODULE ga = LoadLibraryW((dir + L"\\GameAssembly.dll").c_str());
	if (!ga) {
		fwprintf(stderr, L"LoadLibrary GameAssembly.dll failed (%lu)\n", GetLastError());
		return 1;
	}
	g_module = (uint8_t*)ga;
	wprintf(L"loaded  GameAssembly @ %p\n", (void*)ga);

	// The registration structure is found by scanning the file image, the same way metadec does it.
	std::vector<uint8_t> on_disk;
	if (!read_file(dir + L"\\GameAssembly.dll", on_disk)) {
		fwprintf(stderr, L"cannot read GameAssembly.dll\n");
		return 1;
	}
	pe::Image img;
	if (!pe::parse(img, on_disk.data(), on_disk.size(), false)) {
		fwprintf(stderr, L"GameAssembly.dll is not a PE image\n");
		return 1;
	}
	const gareg::Anchors anchors = gareg::find(img);
	if (!anchors.ok) {
		fwprintf(stderr, L"Il2CppMetadataRegistration not located\n");
		return 1;
	}
	wprintf(L"anchors Il2CppMetadataRegistration at VA 0x%llX, %lld types, %lld typedefs\n",
	        (unsigned long long)anchors.registration_va, (long long)anchors.types_count,
	        (long long)anchors.typedef_count);

	uint8_t** registration_slot = find_registration_slot(g_module);
	if (!registration_slot) {
		fwprintf(stderr, L"the registration global was not found in the init\n");
		return 1;
	}
	*registration_slot = g_module + (anchors.registration_va - gareg::kImageBase);
	wprintf(L"planted registration pointer into GameAssembly+0x%llX\n",
	        (unsigned long long)((uint8_t*)registration_slot - g_module));

	if (!g_stub_io && !install_jump(g_module + kFetchRva, (void*)&fake_fetch)) {
		fwprintf(stderr, L"cannot install the fetch detour\n");
		return 1;
	}
	if (g_stub_io && (!install_jump(g_module + kOpenRva, (void*)&fake_open) ||
	                  !install_jump(g_module + kReadRva, (void*)&fake_read) ||
	                  !install_jump(g_module + kFetchRva, (void*)&fake_fetch))) {
		fwprintf(stderr, L"cannot install the detours\n");
		return 1;
	}
	if (g_stub_insertion && (!install_jump(g_module + kInsertARva, (void*)&fake_insert_a) ||
	                         !install_jump(g_module + kInsertBRva, (void*)&fake_insert_b))) {
		fwprintf(stderr, L"cannot install the insertion detours\n");
		return 1;
	}
	if (g_passthrough) {
		if (!install_passthrough(g_module)) {
			fwprintf(stderr, L"cannot install the passthrough patches\n");
			return 1;
		}
		wprintf(L"patch   decode stopped, the image is taken as read\n");
	}
	wprintf(L"detour  open, read and fetch redirected%s\n", g_stub_insertion ? L", insertion stubbed" : L"");

	AddVectoredExceptionHandler(1, trace_exceptions);
	const int rc = call_init(g_module);
	wprintf(L"init    returned %d\n", rc);
	if (rc < 0)
		return 1;

	auto* buffer_global = (uint8_t**)(g_module + kBufferGlobal);
	uint8_t* finished = *buffer_global;
	if (!finished) {
		fwprintf(stderr, L"the loader left no buffer behind\n");
		return 1;
	}
	wprintf(L"buffer  global holds %p (ours was %p)\n", (void*)finished, (void*)g_buffer);

	// Reading a few typeDefinitions back through the client's own reader is the check that the
	// field order it ended up with matches the order the image stores them in. A name that reads
	// as a real string means the two agree, and that is what init returning 1 does not prove.
	if (g_passthrough) {
		auto read_typedef = (void*(__fastcall*)(void*, const uint8_t*, const void*))(
		    g_module + loader::kTypeDefReadRva);
		const void* widths = g_module + loader::kWidthsRva;
		uint32_t td_off, td_size, td_count, str_off;
		memcpy(&td_off, finished + 12 + 19 * 12, 4);
		memcpy(&td_size, finished + 12 + 19 * 12 + 4, 4);
		memcpy(&td_count, finished + 12 + 19 * 12 + 8, 4);
		memcpy(&str_off, finished + 12 + 2 * 12, 4);
		const uint32_t record = td_count ? td_size / td_count : 0;
		wprintf(L"types   %u typeDefinitions of %u bytes\n", td_count, record);

		uint8_t parsed[96];
		for (uint32_t i = 0; i < 3 && i < td_count; ++i) {
			memset(parsed, 0, sizeof parsed);
			read_typedef(parsed, finished + td_off + (size_t)i * record, widths);
			uint32_t name = 0;
			memcpy(&name, parsed, 4);
			const char* text = (const char*)(finished + str_off + name);
			wprintf(L"types   [%u] nameIndex %u -> \"%hs\"\n", i, name,
			        name < g_buffer_size ? text : "out of range");
		}
	}

	// Arena leaves the section triples at byte 12, so the end of the image is the furthest one.
	const uint32_t count = 32;
	size_t needed = g_packed.size() + (g_stub_insertion ? 0 : g_answer_size);
	for (uint32_t i = 0; i < count; ++i) {
		uint32_t offset, size;
		memcpy(&offset, finished + 12 + i * 12, 4);
		memcpy(&size, finished + 12 + i * 12 + 4, 4);
		if (offset < g_buffer_size && size < g_buffer_size && (size_t)offset + size > needed)
			needed = (size_t)offset + size;
	}
	if (needed > g_buffer_size)
		needed = g_buffer_size;

	FILE* f = _wfopen(out.c_str(), L"wb");
	if (!f) {
		fwprintf(stderr, L"cannot write %s\n", out.c_str());
		return 1;
	}
	const bool written = fwrite(finished, 1, needed, f) == needed;
	const bool closed = fclose(f) == 0;
	if (!written || !closed) {
		fwprintf(stderr, L"incomplete write to %s\n", out.c_str());
		return 1;
	}
	wprintf(L"output  %s (%zu bytes)\n", out.c_str(), needed);
	return 0;
}
