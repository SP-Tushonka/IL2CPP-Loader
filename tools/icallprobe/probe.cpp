// A version.dll for running a stock built Unity project on the client's UnityPlayer.dll.
// It turns the player's decipher pass off and registers every engine icall under its real name as
// well, from a table of the names already recovered. Nothing in it belongs in a game install.
#include "../../dll/build_profile.h"
#include "../../dll/runtime.h"
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

namespace loader {
wchar_t g_dir[32768] = {};
FILE* g_log = nullptr;

std::wstring path_in_dir(const wchar_t* leaf) {
	std::wstring p(g_dir);
	if (!p.empty() && p.back() != kSep)
		p += kSep;
	return p + leaf;
}

void logf(const char* format, ...) {
	if (!g_log)
		return;
	va_list args;
	va_start(args, format);
	vfprintf(g_log, format, args);
	va_end(args);
	fputc('\n', g_log);
	fflush(g_log);
}

[[noreturn]] void stop_loading(const char* reason) {
	logf("probe: %s", reason);
	TerminateProcess(GetCurrentProcess(), 1);
	abort();
}

namespace {
using AddInternalCall = void (*)(const char*, void*);

std::unordered_map<std::string, std::string> g_real;
std::unordered_map<std::string, std::string> g_exports;
std::vector<std::pair<std::string, void*>> g_registered;
AddInternalCall real_add = nullptr;
decltype(&GetProcAddress) real_GetProcAddress = nullptr;
decltype(&GetProcAddress) real_baselib_GetProcAddress = nullptr;
int g_translated = 0;
int g_answered = 0;

// Each line is "value<TAB>key", the key being the name the client's player uses
void load_table(const wchar_t* leaf, std::unordered_map<std::string, std::string>& into) {
	FILE* f = _wfopen(path_in_dir(leaf).c_str(), L"rb");
	if (!f) {
		logf("probe: %ls is missing", leaf);
		return;
	}
	char line[1024];
	while (fgets(line, sizeof line, f)) {
		char* tab = strchr(line, '\t');
		if (!tab)
			continue;
		*tab = 0;
		char* key = tab + 1;
		key[strcspn(key, "\r\n")] = 0;
		into[key] = line;
	}
	fclose(f);
	logf("probe: %zu entries from %ls", into.size(), leaf);
}

// The client's GameAssembly has two exports of its own that hand out guard tokens. A stock one
// checks no token, so any answer does
uint64_t stub_export() {
	return 0;
}

void probe_add(const char* name, void* function) {
	g_registered.emplace_back(name, function);
	real_add(name, function);
	const auto found = g_real.find(name);
	if (found != g_real.end()) {
		// il2cpp may keep the pointer, and the table's own strings stay put
		real_add(found->second.c_str(), function);
		++g_translated;
	}
	if (g_registered.size() % 2000 == 0)
		logf("probe: %zu icalls registered, %d also under their real name", g_registered.size(), g_translated);
}

// The client's player asks for every il2cpp entry point under the name its own GameAssembly exports
FARPROC answer(decltype(&GetProcAddress) real, HMODULE module, LPCSTR name) {
	if (!HIWORD(name))
		return real(module, name);
	const auto known = g_exports.find(name);
	if (known == g_exports.end()) {
		const FARPROC found = real(module, name);
		if (!found && strncmp(name, "IL2CPP_API_NAME_", 16) != 0)
			logf("lookup: %s is not exported", name);
		return found;
	}
	if (known->second == "!")
		return (FARPROC)stub_export;
	const FARPROC found = real(module, known->second.c_str());
	if (!found) {
		logf("lookup: %s is not in this GameAssembly", known->second.c_str());
		return nullptr;
	}
	++g_answered;
	if (known->second == "il2cpp_add_internal_call") {
		real_add = (AddInternalCall)found;
		logf("lookup: il2cpp_add_internal_call wrapped after %d answered lookups", g_answered);
		return (FARPROC)probe_add;
	}
	return found;
}

FARPROC WINAPI hook_GetProcAddress(HMODULE module, LPCSTR name) {
	return answer(real_GetProcAddress, module, name);
}

FARPROC WINAPI hook_baselib_GetProcAddress(HMODULE module, LPCSTR name) {
	return answer(real_baselib_GetProcAddress, module, name);
}

constexpr uint8_t kClearEax[5] = {0x33, 0xC0, 0x0F, 0x1F, 0x00};

bool stop_decipher(HMODULE up) {
	uint8_t* base = (uint8_t*)up;
	const uint32_t e = *(uint32_t*)(base + 0x3c);
	const uint32_t stamp = *(uint32_t*)(base + e + 8), image = *(uint32_t*)(base + e + 24 + 56);
	if (stamp != kUnityTimeDateStamp || image != kUnitySizeOfImage) {
		logf("unityplayer: build %08X/%08X is not the client's, nothing patched", stamp, image);
		return true;
	}
	if (base[kDecipherCallRva] != 0xE8 || base[kDecipherVerifyRva] != 0xE8) {
		logf("unityplayer: the decipher call sites are not where the profile says");
		return false;
	}
	const bool ok = write_code(base + kDecipherCallRva, kClearEax, sizeof kClearEax, "decipher call") &&
	                write_code(base + kDecipherVerifyRva, kClearEax, sizeof kClearEax, "decipher verify call");
	logf("unityplayer: decipher pass %s", ok ? "disabled" : "could not be disabled");
	return ok;
}

bool hook_player(HMODULE up) {
	if (!stop_decipher(up))
		return false;
	Import table[] = {
	    {"ADVAPI32.dll", "OpenSCManagerA", (void*)hook_OpenSCManagerA, (void**)&real_OpenSCManagerA},
	    {"ADVAPI32.dll", "OpenServiceA", (void*)hook_OpenServiceA, (void**)&real_OpenServiceA},
	    {"ADVAPI32.dll", "QueryServiceStatusEx", (void*)hook_QueryServiceStatusEx,
	     (void**)&real_QueryServiceStatusEx},
	    {"ADVAPI32.dll", "CloseServiceHandle", (void*)hook_CloseServiceHandle,
	     (void**)&real_CloseServiceHandle},
	    {"KERNEL32.dll", "GetProcAddress", (void*)hook_GetProcAddress, (void**)&real_GetProcAddress},
	};
	// A stock player imports none of the service calls, so only what is there gets hooked
	for (Import& import : table)
		if (find_iat_slot(up, import.dll, import.name))
			hook_imports(up, "unityplayer", &import, 1);
	// The player loads il2cpp's entry points through baselib
	Import lookup = {"KERNEL32.dll", "GetProcAddress", (void*)hook_baselib_GetProcAddress,
	                 (void**)&real_baselib_GetProcAddress};
	HMODULE baselib = GetModuleHandleW(L"baselib.dll");
	if (!baselib || hook_imports(baselib, "baselib", &lookup, 1) != 1)
		logf("probe: baselib's lookups could not be hooked");
	return real_GetProcAddress != nullptr;
}

using Raw = uint64_t (*)(...);
using RawFloat = double (*)(...);
using ResolveIcall = void* (*)(const char*);

struct Slot {
	void* native;
	void* managed;
};

constexpr int kSlots = 8, kArgs = 8, kBufferSize = 1024;

// Where the run is, kept in a mapped file so it is still there after the process dies in a call
struct Progress {
	long long experiment;
	int call;
};

FILE* g_script = nullptr;
FILE* g_results = nullptr;
ResolveIcall g_resolve = nullptr;
std::vector<std::string> g_functions;
std::vector<void*> g_resolved;
std::unordered_map<std::string, int> g_poison;
std::string g_class;
std::wstring g_tag;
Progress g_no_progress = {-1, -1};
Progress* g_progress = &g_no_progress;
Slot g_slots[kSlots] = {};
int g_waiting_slot = -1;
long long g_first = 0, g_end = 1LL << 62;
int g_budget = 20000;

std::wstring tagged(const wchar_t* stem, const wchar_t* extension) {
	return path_in_dir((std::wstring(stem) + g_tag + extension).c_str());
}

LONG WINAPI die_quietly(EXCEPTION_POINTERS*) {
	TerminateProcess(GetCurrentProcess(), 3);
	return EXCEPTION_EXECUTE_HANDLER;
}
uint8_t g_buffers[kArgs][kBufferSize];
uint8_t g_text[kArgs][kBufferSize];

// A variadic call copies every argument into both the integer and the float register of its position,
// so one call shape serves any mix of integers, floats and pointers
bool guarded_call(void* function, const double* a, bool floating, uint64_t* result, DWORD* code) {
	__try {
		if (floating) {
			const double value = ((RawFloat)function)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
			memcpy(result, &value, 8);
		} else {
			*result = ((Raw)function)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
		}
		return true;
	} __except (*code = GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER) {
		return false;
	}
}

bool guarded_copy(uint8_t* into, const void* from, size_t size) {
	__try {
		memcpy(into, from, size);
		return true;
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		return false;
	}
}

int hex_bytes(const char* text, uint8_t* into, int capacity) {
	int count = 0;
	unsigned value;
	while (count < capacity && sscanf(text + count * 2, "%2x", &value) == 1)
		into[count++] = (uint8_t)value;
	return count;
}

void write_hex(const uint8_t* bytes, size_t size) {
	fputc('\t', g_results);
	for (size_t i = 0; i < size; ++i)
		fprintf(g_results, "%02x", bytes[i]);
}

void* function_at(size_t index) {
	if (index >= g_functions.size() || !g_resolve)
		return nullptr;
	if (g_resolved.size() < g_functions.size())
		g_resolved.resize(g_functions.size(), (void*)1);
	if (g_resolved[index] == (void*)1)
		g_resolved[index] = g_resolve(g_functions[index].c_str());
	return g_resolved[index];
}

// A call line is "C", the function's index, the kind of value it returns, then one token per argument
void run_call(char* line) {
	enum { kNone, kStruct, kText };
	uint64_t raw[kArgs] = {};
	int outputs[kArgs] = {}, sizes[kArgs] = {};
	const char* trouble = nullptr;
	char* context = nullptr;
	strtok_s(line, "\t", &context);
	const char* index = strtok_s(nullptr, "\t", &context);
	const char* returns = strtok_s(nullptr, "\t", &context);
	if (!index || !returns)
		return;
	const size_t number = strtoull(index, nullptr, 10);
	void* function = function_at(number);
	if (!function)
		trouble = "nofn";
	++g_progress->call;
	std::string form;
	int count = 0;
	for (char* token = strtok_s(nullptr, "\t", &context); token && count < kArgs; token = strtok_s(nullptr, "\t", &context), ++count) {
		uint8_t* buffer = g_buffers[count];
		memset(buffer, 0, kBufferSize);
		const char kind = token[0];
		form += kind;
		if (kind == 'q') {
			outputs[count] = kStruct;
			sizes[count] = hex_bytes(token + 1, buffer, kBufferSize);
			raw[count] = (uint64_t)buffer;
		} else if (kind == 'p' || kind == 'o' || kind == 'w') {
			const Slot& slot = g_slots[atoi(token + 1) % kSlots];
			void* object = kind == 'p' ? slot.native : slot.managed;
			if (!object)
				trouble = "noobj";
			memcpy(buffer, &object, 8);
			raw[count] = kind == 'w' ? (uint64_t)buffer : (uint64_t)object;
		} else if (kind == 'i') {
			raw[count] = strtoull(token + 1, nullptr, 16);
		} else if (kind == 'b') {
			hex_bytes(token + 1, buffer, kBufferSize);
			raw[count] = (uint64_t)buffer;
		} else if (kind == 'r') {
			outputs[count] = kStruct;
			sizes[count] = atoi(token + 1) % kBufferSize;
			raw[count] = (uint64_t)buffer;
		} else if (kind == 's') {
			const int length = hex_bytes(token + 1, g_text[count], kBufferSize);
			void* begin = g_text[count];
			const int chars = length / 2;
			memcpy(buffer, &begin, 8);
			memcpy(buffer + 8, &chars, 4);
			raw[count] = (uint64_t)buffer;
		} else if (kind == 't') {
			outputs[count] = kText;
			raw[count] = (uint64_t)buffer;
		}
	}
	// A call that ended an earlier run is never made again on that class with those arguments
	if (!trouble && number < g_functions.size() &&
	    (g_poison.count(g_functions[number] + "\t" + g_class + "\t" + form) || g_poison.count(g_functions[number] + "\t*\t*")))
		trouble = "poison";
	if (trouble) {
		fprintf(g_results, "C\t%s\n", trouble);
		return;
	}
	double arguments[kArgs];
	memcpy(arguments, raw, sizeof raw);
	uint64_t result = 0;
	DWORD code = 0;
	if (!guarded_call(function, arguments, returns[0] == 'f', &result, &code)) {
		fprintf(g_results, "C\t%08lX\n", code);
		return;
	}
	const int width = returns[0] == 'v' ? 0 : atoi(returns + 1);
	fputs("C\tok", g_results);
	write_hex((const uint8_t*)&result, width);
	for (int i = 0; i < count; ++i) {
		if (outputs[i] == kStruct) {
			write_hex(g_buffers[i], sizes[i]);
		} else if (outputs[i] == kText) {
			void* begin;
			int chars;
			memcpy(&begin, g_buffers[i], 8);
			memcpy(&chars, g_buffers[i] + 8, 4);
			const size_t size = chars > 0 && chars <= kBufferSize / 2 ? (size_t)chars * 2 : 0;
			if (begin && size && guarded_copy(g_text[i], begin, size))
				write_hex(g_text[i], size);
			else
				fprintf(g_results, "\t%s", begin ? "unreadable" : "null");
		}
	}
	fputc('\n', g_results);
}

bool open_script() {
	g_script = _wfopen(path_in_dir(L"icallprobe_script.txt").c_str(), L"rb");
	g_results = _wfopen(tagged(L"icallprobe_results", L".txt").c_str(), L"ab");
	if (!g_script || !g_results) {
		logf("probe: no script to run");
		return false;
	}
	setvbuf(g_results, nullptr, _IOFBF, 1 << 20);
	// The resume file holds the first experiment to run, the one to stop before and how many to run
	if (FILE* resume = _wfopen(tagged(L"icallprobe_resume", L".txt").c_str(), L"rb")) {
		fscanf(resume, "%lld %lld %d", &g_first, &g_end, &g_budget);
		fclose(resume);
	}
	if (FILE* poison = _wfopen(path_in_dir(L"icallprobe_poison.txt").c_str(), L"rb")) {
		char line[1024];
		while (fgets(line, sizeof line, poison)) {
			line[strcspn(line, "\r\n")] = 0;
			g_poison[line] = 1;
		}
		fclose(poison);
	}
	HANDLE file = CreateFileW(tagged(L"icallprobe_progress", L".bin").c_str(), GENERIC_READ | GENERIC_WRITE,
	                          FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (file != INVALID_HANDLE_VALUE) {
		if (HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READWRITE, 0, sizeof(Progress), nullptr))
			if (void* view = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(Progress)))
				g_progress = (Progress*)view;
	}
	*g_progress = {-1, -1};
	if (HMODULE assembly = GetModuleHandleW(L"GameAssembly.dll"))
		g_resolve = (ResolveIcall)GetProcAddress(assembly, "il2cpp_resolve_icall");
	// The engine's own crash handler writes a dump for every run a wrong call ends
	SetUnhandledExceptionFilter(die_quietly);
	logf("probe: script opened for experiments %lld to %lld, %d a run, %zu poisoned calls, resolver %p", g_first,
	     g_end, g_budget, g_poison.size(), (void*)g_resolve);
	return true;
}

DWORD WINAPI wait_for_player(LPVOID) {
	for (int i = 0; i < 5000; ++i) {
		if (HMODULE up = GetModuleHandleW(L"UnityPlayer.dll")) {
			if (!hook_player(up))
				stop_loading("the player could not be hooked");
			return 0;
		}
		Sleep(1);
	}
	stop_loading("UnityPlayer.dll never loaded");
}
}
}

using namespace loader;

// Runs the script up to its next object request and returns the length of the class name the host has
// to create. Zero means the run is over
extern "C" __declspec(dllexport) int icallprobe_step(char* class_name, int capacity) {
	static std::vector<char> line(1 << 20);
	static int done = 0;
	static bool skipping = true;
	if (!g_script && !open_script())
		return 0;
	while (fgets(line.data(), (int)line.size(), g_script)) {
		line[strcspn(line.data(), "\r\n")] = 0;
		const char kind = line[0];
		if (kind == 'F') {
			const char* name = strchr(line.data() + 2, '\t');
			if (name)
				g_functions.emplace_back(name + 1);
		} else if (kind == 'X') {
			const long long id = strtoll(line.data() + 2, nullptr, 10);
			skipping = id < g_first;
			if (skipping)
				continue;
			if (id >= g_end)
				break;
			if (done++ >= g_budget) {
				fprintf(g_results, "Q\t%lld\n", id);
				fflush(g_results);
				return 0;
			}
			*g_progress = {id, -1};
			g_class.clear();
			memset(g_slots, 0, sizeof g_slots);
			fprintf(g_results, "X\t%lld\n", id);
			fflush(g_results);
		} else if (skipping) {
			continue;
		} else if (kind == 'N') {
			g_waiting_slot = atoi(line.data() + 2) % kSlots;
			const char* name = strchr(line.data() + 2, '\t');
			if (!name)
				continue;
			const int length = (int)strlen(name + 1);
			if (length >= capacity)
				continue;
			if (g_waiting_slot == 0)
				g_class = name + 1;
			memcpy(class_name, name + 1, length);
			return length;
		} else if (kind == 'C') {
			run_call(line.data());
		}
	}
	fputs("E\n", g_results);
	fflush(g_results);
	return 0;
}

extern "C" __declspec(dllexport) void icallprobe_object(void* native, void* managed) {
	if (g_waiting_slot < 0 || !g_results)
		return;
	g_slots[g_waiting_slot] = {native, managed};
	fprintf(g_results, "N\t%d\t%d\n", g_waiting_slot, native || managed ? 1 : 0);
	g_waiting_slot = -1;
}

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
	if (reason != DLL_PROCESS_ATTACH)
		return TRUE;
	resolve_forwards();
	const DWORD length = GetModuleFileNameW(nullptr, g_dir, _countof(g_dir));
	if (!length || length >= _countof(g_dir))
		return FALSE;
	wchar_t* slash = wcsrchr(g_dir, L'\\');
	// The crash handler beside the player loads this DLL too and only needs the forwards
	if (!slash || _wcsnicmp(slash + 1, L"UnityCrashHandler", 17) == 0)
		return TRUE;
	*slash = 0;
	// Several players can share a folder, each with its own tag on the files it writes
	wchar_t tag[64] = {};
	if (GetEnvironmentVariableW(L"ICALLPROBE_TAG", tag, _countof(tag)))
		g_tag = std::wstring(L"_") + tag;
	g_log = _wfopen(tagged(L"icallprobe", L".log").c_str(), L"w");
	load_table(L"icallprobe_names.tsv", g_real);
	load_table(L"icallprobe_exports.tsv", g_exports);
	if (HMODULE up = GetModuleHandleW(L"UnityPlayer.dll")) {
		if (!hook_player(up))
			stop_loading("the player could not be hooked");
	} else if (HANDLE worker = CreateThread(nullptr, 0, wait_for_player, nullptr, 0, nullptr)) {
		CloseHandle(worker);
	}
	return TRUE;
}
