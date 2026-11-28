#define _CRT_SECURE_NO_WARNINGS
// gadec makes the game's own UnityPlayer decrypt GameAssembly, then writes the plaintext image.
//
//   gadec <game dir> [-o out.dll]
//
// 1.3.5 ships GameAssembly with its .text and il2cpp sections enciphered and its entry point and
// TLS callback blanked. UnityPlayer restores all four from a record table marked in GameAssembly's
// .data, so loading both modules and calling that routine yields a decrypted image without running
// a line of game code.
//
// Nothing here is tied to a build. The patcher is found through the two section name strings it
// takes, and Unity's memory manager, which is null in a process that never started the engine, is
// given a stand in reached through the global the "Overloaded New" wrapper loads.
#include <windows.h>

#include <process.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include <filesystem>

namespace {

struct Image {
	uint8_t* base = nullptr;
	IMAGE_NT_HEADERS64* nt = nullptr;
	IMAGE_SECTION_HEADER* sections = nullptr;
	WORD count = 0;
};

bool open_image(uint8_t* base, Image& out) {
	auto* dos = (IMAGE_DOS_HEADER*)base;
	if (dos->e_magic != IMAGE_DOS_SIGNATURE)
		return false;
	auto* nt = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
	if (nt->Signature != IMAGE_NT_SIGNATURE)
		return false;

	out.base = base;
	out.nt = nt;
	out.sections = IMAGE_FIRST_SECTION(nt);
	out.count = nt->FileHeader.NumberOfSections;
	return true;
}

IMAGE_SECTION_HEADER* section_named(const Image& img, const char* name) {
	for (WORD i = 0; i < img.count; ++i)
		if (!strncmp((const char*)img.sections[i].Name, name, 8))
			return &img.sections[i];
	return nullptr;
}

IMAGE_SECTION_HEADER* section_holding(const Image& img, DWORD rva) {
	for (WORD i = 0; i < img.count; ++i)
		if (rva >= img.sections[i].VirtualAddress &&
		    rva < img.sections[i].VirtualAddress + img.sections[i].Misc.VirtualSize)
			return &img.sections[i];
	return nullptr;
}

std::vector<uint8_t*> find_bytes(const Image& img, IMAGE_SECTION_HEADER* s, const void* needle, size_t n,
                                 size_t limit) {
	std::vector<uint8_t*> hits;
	if (!s)
		return hits;

	uint8_t* from = img.base + s->VirtualAddress;
	const size_t span = s->Misc.VirtualSize;
	for (size_t i = 0; i + n <= span && hits.size() < limit; ++i)
		if (!memcmp(from + i, needle, n))
			hits.push_back(from + i);
	return hits;
}

// Every RIP relative operand in a code section that resolves to `target`. The displacement sits at
// the end of most instructions, so a few trailing immediate widths are allowed for.
std::vector<uint8_t*> find_rip_refs(const Image& img, IMAGE_SECTION_HEADER* code, uint8_t* target,
                                    size_t limit) {
	std::vector<uint8_t*> hits;
	uint8_t* from = img.base + code->VirtualAddress;
	const size_t span = code->Misc.VirtualSize;

	for (size_t i = 0; i + 8 <= span && hits.size() < limit; ++i) {
		int32_t disp;
		memcpy(&disp, from + i, 4);
		for (int extra = 0; extra <= 4; ++extra)
			if (from + i + 4 + extra + disp == target) {
				hits.push_back(from + i);
				break;
			}
	}
	return hits;
}

// The function an address belongs to, straight out of .pdata, which beats guessing at prologues.
uint8_t* function_of(const Image& img, uint8_t* addr) {
	const IMAGE_DATA_DIRECTORY& dir = img.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
	if (!dir.VirtualAddress || !dir.Size)
		return nullptr;

	auto* table = (RUNTIME_FUNCTION*)(img.base + dir.VirtualAddress);
	const size_t n = dir.Size / sizeof(RUNTIME_FUNCTION);
	const DWORD rva = (DWORD)(addr - img.base);

	size_t lo = 0, hi = n;
	while (lo < hi) {
		const size_t mid = (lo + hi) / 2;
		if (rva < table[mid].BeginAddress)
			hi = mid;
		else if (rva >= table[mid].EndAddress)
			lo = mid + 1;
		else
			return img.base + table[mid].BeginAddress;
	}
	return nullptr;
}

// The slot in a data section that holds a pointer to `target`, as the section name strings are
// reached through one.
uint8_t* pointer_slot_to(const Image& img, uint8_t* target) {
	for (WORD i = 0; i < img.count; ++i) {
		if (img.sections[i].Characteristics & IMAGE_SCN_CNT_CODE)
			continue;

		uint8_t* from = img.base + img.sections[i].VirtualAddress;
		const size_t span = img.sections[i].Misc.VirtualSize;
		for (size_t o = 0; o + 8 <= span; o += 8) {
			uint8_t* value;
			memcpy(&value, from + o, 8);
			if (value == target)
				return from + o;
		}
	}
	return nullptr;
}

// The routine that decrypts a mapped GameAssembly: it is the only one taking both section names.
uint8_t* find_patcher(const Image& up, IMAGE_SECTION_HEADER* text, IMAGE_SECTION_HEADER* rdata) {
	const char* names[2] = {".text", "il2cpp"};
	std::vector<uint8_t*> owners[2];

	for (int i = 0; i < 2; ++i) {
		const std::vector<uint8_t*> strings = find_bytes(up, rdata, names[i], strlen(names[i]) + 1, 8);
		for (uint8_t* str : strings) {
			uint8_t* slot = pointer_slot_to(up, str);
			if (!slot)
				continue;
			for (uint8_t* ref : find_rip_refs(up, text, slot, 32)) {
				uint8_t* fn = function_of(up, ref);
				if (fn)
					owners[i].push_back(fn);
			}
		}
	}

	for (uint8_t* a : owners[0])
		for (uint8_t* b : owners[1])
			if (a == b)
				return a;
	return nullptr;
}

// The global holding Unity's MemoryManager, loaded into rcx by the "Overloaded New" wrapper.
uint8_t** find_memory_manager_slot(const Image& up, IMAGE_SECTION_HEADER* text, IMAGE_SECTION_HEADER* rdata) {
	const char* label = "Overloaded New";
	for (uint8_t* str : find_bytes(up, rdata, label, strlen(label) + 1, 8)) {
		for (uint8_t* ref : find_rip_refs(up, text, str, 32)) {
			uint8_t* fn = function_of(up, ref);
			if (!fn)
				continue;

			// Walk the wrapper for the first `mov rcx, [rip+disp]`, which is the global.
			for (size_t i = 0; i < 0x80; ++i) {
				if (fn[i] != 0x48 || fn[i + 1] != 0x8B || fn[i + 2] != 0x0D)
					continue;
				int32_t disp;
				memcpy(&disp, fn + i + 3, 4);
				return (uint8_t**)(fn + i + 7 + disp);
			}
		}
	}
	return nullptr;
}

void* __fastcall fake_allocate(void* /*manager*/, size_t size, size_t align, unsigned short /*label*/,
                               int /*a5*/, const char* /*name*/, int /*a7*/) {
	if (align < 16)
		align = 16;
	return _aligned_malloc(size ? size : 1, align);
}

// Answering "handled" keeps the free wrappers off the null manager and off the CRT. Nothing is
// given back, the process ends first.
char __fastcall fake_free(void* /*manager*/, void* /*block*/, int /*a3*/, int /*a4*/, int /*a5*/) {
	return 1;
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

// Every `call rel32` target inside one function, read off its .pdata bounds.
std::vector<uint8_t*> call_targets(const Image& img, uint8_t* fn) {
	std::vector<uint8_t*> targets;
	const IMAGE_DATA_DIRECTORY& dir = img.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
	auto* table = (RUNTIME_FUNCTION*)(img.base + dir.VirtualAddress);
	const size_t n = dir.Size / sizeof(RUNTIME_FUNCTION);
	const DWORD rva = (DWORD)(fn - img.base);

	DWORD end = 0;
	for (size_t i = 0; i < n; ++i)
		if (table[i].BeginAddress == rva) {
			end = table[i].EndAddress;
			break;
		}
	if (!end)
		return targets;

	for (DWORD at = rva; at + 5 <= end; ++at) {
		if (img.base[at] != 0xE8)
			continue;
		int32_t rel;
		memcpy(&rel, img.base + at + 1, 4);
		targets.push_back(img.base + at + 5 + rel);
	}
	return targets;
}

// Unity's memory manager is null in a process that never started the engine, so the allocate and
// free cores are sent to the CRT instead. Both are found from the manager global: every function
// that loads it is a wrapper, the core the "Overloaded New" wrapper calls is allocate, and the most
// called of the rest is free.
struct AllocatorCores {
	uint8_t* allocate = nullptr;
	uint8_t* free = nullptr;
};

AllocatorCores find_allocator_cores(const Image& up, IMAGE_SECTION_HEADER* text, IMAGE_SECTION_HEADER* rdata,
                                    uint8_t** manager_slot) {
	AllocatorCores cores;

	std::vector<uint8_t*> wrappers;
	for (uint8_t* ref : find_rip_refs(up, text, (uint8_t*)manager_slot, 512)) {
		uint8_t* fn = function_of(up, ref);
		if (!fn)
			continue;
		bool seen = false;
		for (uint8_t* w : wrappers)
			seen = seen || w == fn;
		if (!seen)
			wrappers.push_back(fn);
	}

	const char* label = "Overloaded New";
	for (uint8_t* str : find_bytes(up, rdata, label, strlen(label) + 1, 8)) {
		for (uint8_t* ref : find_rip_refs(up, text, str, 32)) {
			uint8_t* fn = function_of(up, ref);
			if (!fn)
				continue;
			const std::vector<uint8_t*> targets = call_targets(up, fn);
			if (targets.size() == 1)
				cores.allocate = targets[0];
		}
	}

	std::vector<std::pair<uint8_t*, int>> counts;
	for (uint8_t* w : wrappers)
		for (uint8_t* t : call_targets(up, w)) {
			if (t == cores.allocate)
				continue;
			bool found = false;
			for (auto& c : counts)
				if (c.first == t) {
					++c.second;
					found = true;
					break;
				}
			if (!found)
				counts.push_back({t, 1});
		}

	int best = 0;
	for (auto& c : counts)
		if (c.second > best) {
			best = c.second;
			cores.free = c.first;
		}
	return cores;
}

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

bool write_file(const std::wstring& path, const std::vector<uint8_t>& data) {
	FILE* f = _wfopen(path.c_str(), L"wb");
	if (!f)
		return false;
	const bool ok = fwrite(data.data(), 1, data.size(), f) == data.size();
	fclose(f);
	return ok;
}

// Relocated qwords hold load time addresses in memory and preferred ones on disk, and the cipher
// leaves them alone, so every DIR64 entry has to be biased back before the dump is written.
size_t unrelocate(std::vector<uint8_t>& file, const Image& mapped, uint64_t delta) {
	if (delta == 0)
		return 0;

	Image onDisk;
	if (!open_image(file.data(), onDisk))
		return 0;

	const auto rva_to_raw = [&](DWORD rva) -> uint8_t* {
		IMAGE_SECTION_HEADER* s = section_holding(onDisk, rva);
		if (!s)
			return nullptr;
		const DWORD offset = rva - s->VirtualAddress;
		return offset < s->SizeOfRawData ? file.data() + s->PointerToRawData + offset : nullptr;
	};

	const IMAGE_DATA_DIRECTORY& dir =
	    onDisk.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
	size_t fixed = 0;
	DWORD walked = 0;
	while (walked < dir.Size) {
		auto* block = (IMAGE_BASE_RELOCATION*)(mapped.base + dir.VirtualAddress + walked);
		if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION))
			break;

		const DWORD entries = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
		auto* entry = (WORD*)(block + 1);
		for (DWORD i = 0; i < entries; ++i) {
			if ((entry[i] >> 12) != IMAGE_REL_BASED_DIR64)
				continue;
			uint8_t* slot = rva_to_raw(block->VirtualAddress + (entry[i] & 0xFFF));
			if (!slot)
				continue;

			uint64_t value;
			memcpy(&value, slot, 8);
			value -= delta;
			memcpy(slot, &value, 8);
			++fixed;
		}
		walked += block->SizeOfBlock;
	}
	return fixed;
}

void* g_fault_at = nullptr;
uint64_t g_trace[24] = {};
int g_trace_count = 0;

int record_fault(EXCEPTION_POINTERS* info, uint8_t* up, size_t up_size) {
	g_fault_at = info->ExceptionRecord->ExceptionAddress;

	// A cold call into the game has no unwind data here, so return addresses are picked out of the
	// stack by range instead.
	auto* sp = (uint64_t*)info->ContextRecord->Rsp;
	for (int i = 0; i < 2048 && g_trace_count < (int)(sizeof g_trace / sizeof g_trace[0]); ++i) {
		const uint64_t v = sp[i];
		if (v > (uint64_t)up && v < (uint64_t)up + up_size)
			g_trace[g_trace_count++] = v - (uint64_t)up;
	}
	return EXCEPTION_EXECUTE_HANDLER;
}

// Kept free of C++ objects so the SEH guard compiles, the call lands in the game's own code.
int call_patcher(uint8_t* patcher, HMODULE up, HMODULE ga, size_t up_size) {
	auto decrypt = (int(__fastcall*)(void*, void*))patcher;
	char scratch = 0;
	__try {
		return decrypt(&scratch, ga);
	} __except (record_fault(GetExceptionInformation(), (uint8_t*)up, up_size)) {
		fwprintf(stderr, L"decrypt raised 0x%08lX at UnityPlayer+0x%llX\n", GetExceptionCode(),
		         (unsigned long long)((uint8_t*)g_fault_at - (uint8_t*)up));
		fwprintf(stderr, L"stack return addresses (UnityPlayer+):");
		for (int i = 0; i < g_trace_count; ++i)
			fwprintf(stderr, L" 0x%llX", (unsigned long long)g_trace[i]);
		fwprintf(stderr, L"\n");
		return -1;
	}
}

} // namespace

std::wstring quote_arg(const std::wstring& s) {
	return L"\"" + s + L"\"";
}

std::wstring beside_self(const wchar_t* self, const wchar_t* leaf) {
	std::wstring dir(self);
	const size_t cut = dir.find_last_of(L"\\/");
	return cut == std::wstring::npos ? std::wstring(leaf) : dir.substr(0, cut + 1) + leaf;
}

int wmain(int argc, wchar_t** argv) {
	std::wstring dir, out, delta_path, hdiffz;
	for (int i = 1; i < argc; ++i) {
		if (!wcscmp(argv[i], L"-o") && i + 1 < argc)
			out = argv[++i];
		else if (!wcscmp(argv[i], L"-d") && i + 1 < argc)
			delta_path = argv[++i];
		else if (!wcscmp(argv[i], L"--hdiffz") && i + 1 < argc)
			hdiffz = argv[++i];
		else if (argv[i][0] != L'-')
			dir = argv[i];
	}
	if (dir.empty()) {
		fwprintf(stderr, L"usage: gadec <game dir> [-o out.dll] [-d out.delta] [--hdiffz path]\n");
		return 2;
	}
	setvbuf(stdout, nullptr, _IONBF, 0);
	setvbuf(stderr, nullptr, _IONBF, 0);

	while (!dir.empty() && (dir.back() == L'\\' || dir.back() == L'/'))
		dir.pop_back();
	if (out.empty())
		out = dir + L"\\GameAssembly.decrypted.dll";
	dir = std::filesystem::absolute(dir).wstring();
	out = std::filesystem::absolute(out).wstring();

	const std::wstring ga_path = dir + L"\\GameAssembly.dll";
	const std::wstring up_path = dir + L"\\UnityPlayer.dll";

	std::vector<uint8_t> file;
	if (!read_file(ga_path, file)) {
		fwprintf(stderr, L"cannot read %s\n", ga_path.c_str());
		return 1;
	}
	wprintf(L"input   %s (%zu bytes)\n", ga_path.c_str(), file.size());

	// Running the pass over an already decrypted image would ruin it. Real code sits near 6 bits of
	// entropy a byte and ciphertext near 8.
	Image probe;
	if (open_image(file.data(), probe)) {
		IMAGE_SECTION_HEADER* probe_text = section_named(probe, ".text");
		if (probe_text && probe_text->PointerToRawData + 0x50000 <= file.size()) {
			size_t counts[256] = {};
			const uint8_t* at = file.data() + probe_text->PointerToRawData + 0x40000;
			for (size_t i = 0; i < 0x10000; ++i)
				++counts[at[i]];

			double entropy = 0.0;
			for (size_t c : counts)
				if (c) {
					const double p = (double)c / 65536.0;
					entropy -= p * log2(p);
				}
			wprintf(L"probe   .text entropy %.2f\n", entropy);
			if (entropy < 7.5) {
				fwprintf(stderr, L"this GameAssembly is already decrypted, nothing to do\n");
				return 1;
			}
		}
	}

	// The game dir has to be the search path or GameAssembly's own dependencies do not resolve.
	SetDllDirectoryW(dir.c_str());
	HMODULE up = LoadLibraryW(up_path.c_str());
	if (!up) {
		fwprintf(stderr, L"LoadLibrary %s failed (%lu)\n", up_path.c_str(), GetLastError());
		return 1;
	}
	HMODULE ga = LoadLibraryW(ga_path.c_str());
	if (!ga) {
		fwprintf(stderr, L"LoadLibrary %s failed (%lu)\n", ga_path.c_str(), GetLastError());
		return 1;
	}

	Image up_img, ga_img;
	if (!open_image((uint8_t*)up, up_img) || !open_image((uint8_t*)ga, ga_img)) {
		fwprintf(stderr, L"UnityPlayer or GameAssembly is not a PE64 image\n");
		return 1;
	}
	wprintf(L"loaded  UnityPlayer @ %p, GameAssembly @ %p\n", (void*)up, (void*)ga);

	IMAGE_SECTION_HEADER* up_text = section_named(up_img, ".text");
	IMAGE_SECTION_HEADER* up_rdata = section_named(up_img, ".rdata");
	if (!up_text || !up_rdata) {
		fwprintf(stderr, L"UnityPlayer has no .text or .rdata\n");
		return 1;
	}

	uint8_t* patcher = find_patcher(up_img, up_text, up_rdata);
	if (!patcher) {
		fwprintf(stderr, L"cannot find the section patcher, no function takes both section names\n");
		return 1;
	}
	wprintf(L"found   patcher at UnityPlayer+0x%llX\n", (unsigned long long)(patcher - (uint8_t*)up));

	uint8_t** manager_slot = find_memory_manager_slot(up_img, up_text, up_rdata);
	if (!manager_slot) {
		fwprintf(stderr, L"cannot find the memory manager global\n");
		return 1;
	}
	wprintf(L"found   memory manager global at UnityPlayer+0x%llX (currently %p)\n",
	        (unsigned long long)((uint8_t*)manager_slot - (uint8_t*)up), (void*)*manager_slot);

	if (*manager_slot == nullptr) {
		const AllocatorCores cores = find_allocator_cores(up_img, up_text, up_rdata, manager_slot);
		if (!cores.allocate || !cores.free) {
			fwprintf(stderr, L"cannot find both allocator cores (allocate %p, free %p)\n",
			         (void*)cores.allocate, (void*)cores.free);
			return 1;
		}
		if (!install_jump(cores.allocate, (void*)&fake_allocate) ||
		    !install_jump(cores.free, (void*)&fake_free)) {
			fwprintf(stderr, L"cannot detour the allocator cores\n");
			return 1;
		}
		wprintf(L"detour  allocate at UnityPlayer+0x%llX and free at UnityPlayer+0x%llX sent to the CRT\n",
		        (unsigned long long)(cores.allocate - (uint8_t*)up),
		        (unsigned long long)(cores.free - (uint8_t*)up));
	}

	const int rc = call_patcher(patcher, up, ga, up_img.nt->OptionalHeader.SizeOfImage);
	if (rc != 0) {
		// Non zero is the PeFormat exception code the routine caught, 51 section, 60/61 marker, 62 size.
		fwprintf(stderr, L"decrypt refused the image, PeFormat code %d\n", rc);
		return 1;
	}
	wprintf(L"decrypt ok\n");

	size_t copied = 0;
	for (WORD i = 0; i < ga_img.count; ++i) {
		const IMAGE_SECTION_HEADER& s = ga_img.sections[i];
		if (!(s.Characteristics & IMAGE_SCN_CNT_CODE) || s.SizeOfRawData == 0)
			continue;

		const DWORD size = s.SizeOfRawData < s.Misc.VirtualSize ? s.SizeOfRawData : s.Misc.VirtualSize;
		memcpy(file.data() + s.PointerToRawData, ga_img.base + s.VirtualAddress, size);
		copied += size;
		wprintf(L"section %.8hs rva 0x%X, %lu bytes taken from memory\n", s.Name, s.VirtualAddress, size);
	}

	const uint64_t delta = (uint64_t)ga_img.base - ga_img.nt->OptionalHeader.ImageBase;
	const size_t fixed = unrelocate(file, ga_img, delta);
	wprintf(L"rebase  delta 0x%llX, %zu relocations biased back\n", (unsigned long long)delta, fixed);

	if (!write_file(out, file)) {
		fwprintf(stderr, L"cannot write %s\n", out.c_str());
		return 1;
	}
	wprintf(L"output  %s (%zu bytes, %zu bytes of code decrypted)\n", out.c_str(), file.size(), copied);

	// The release ships the difference against the client's own file rather than the file itself.
	if (!delta_path.empty()) {
		const std::wstring tool = hdiffz.empty() ? beside_self(argv[0], L"hdiffz.exe") : hdiffz;
		const std::wstring stock = dir + L"\\GameAssembly.dll";
		const std::wstring a = quote_arg(tool), b = quote_arg(stock), c = quote_arg(out),
		                   d = quote_arg(delta_path);
		const int rc = (int)_wspawnl(_P_WAIT, tool.c_str(), a.c_str(), L"-s-64", L"-c-zstd-21-24",
		                             L"-d", b.c_str(), c.c_str(), d.c_str(), nullptr);
		if (rc != 0) {
			fwprintf(stderr, L"hdiffz failed (%d) using %s\n", rc, tool.c_str());
			return 1;
		}
		wprintf(L"output  %s (launcher delta, shipped file to decrypted)\n", delta_path.c_str());
	}
	return 0;
}
