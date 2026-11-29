#include "runtime.h"
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <vector>

namespace loader {
FILE* g_log = nullptr;
CRITICAL_SECTION g_log_cs;
HANDLE fault_log = INVALID_HANDLE_VALUE;

void logf(const char* fmt, ...) {
	PreserveLastError preserve;
	if (!g_log)
		return;
	EnterCriticalSection(&g_log_cs);
	va_list ap;
	va_start(ap, fmt);
	vfprintf(g_log, fmt, ap);
	va_end(ap);
	fputc('\n', g_log);
	fflush(g_log);
	LeaveCriticalSection(&g_log_cs);
}

// Unity writes no dump for these and the managed side logs nothing, so the faulting module,
// offset and a rough caller chain are written here. Reports only, never handles.
// The exception path does not use the normal logger's critical section or FILE*.
// One WriteFile per record also prevents partial-line interleaving between threads.
void keep_fault_log(bool keep) {
	FILE_DISPOSITION_INFO info{!keep};
	SetFileInformationByHandle(fault_log, FileDispositionInfo, &info, sizeof info);
}

void fault_logf(const char* fmt, ...) {
	if (fault_log == INVALID_HANDLE_VALUE)
		return;
	static LONG kept = 0;
	if (!InterlockedExchange(&kept, 1))
		keep_fault_log(true);
	char line[1024];
	va_list args;
	va_start(args, fmt);
	const int length = vsnprintf(line, sizeof(line) - 1, fmt, args);
	va_end(args);
	if (length < 0)
		return;
	const DWORD used = static_cast<DWORD>(length < sizeof(line) - 1 ? length : sizeof(line) - 2);
	line[used] = '\n';
	DWORD written;
	WriteFile(fault_log, line, used + 1, &written, nullptr);
}

LONG report_exception(PEXCEPTION_POINTERS info) {
	static LONG reported = 0;
	if (info->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
		return EXCEPTION_CONTINUE_SEARCH;

	void* at = info->ExceptionRecord->ExceptionAddress;
	HMODULE mod = nullptr;
	char name[MAX_PATH] = "<unknown>";
	if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
	                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
	                       (LPCSTR)at, &mod) &&
	    mod) {
		GetModuleFileNameA(mod, name, sizeof name);
	}
	const char* leaf = strrchr(name, kSep);
	leaf = leaf ? leaf + 1 : name;
	// Managed null references surface as access violations raised through KERNELBASE and are handled.
	if (_stricmp(leaf, "KERNELBASE.dll") == 0)
		return EXCEPTION_CONTINUE_SEARCH;
	if (InterlockedIncrement(&reported) > 4)
		return EXCEPTION_CONTINUE_SEARCH;
	const bool has_info = info->ExceptionRecord->NumberParameters >= 2;
	const ULONG_PTR op = has_info ? info->ExceptionRecord->ExceptionInformation[0] : 0;
	const ULONG_PTR addr = has_info ? info->ExceptionRecord->ExceptionInformation[1] : 0;
	fault_logf("FAULT: access violation %s 0x%llX at %s+0x%llX", op == 1 ? "writing" : "reading",
	           (unsigned long long)addr, leaf,
	           mod ? (unsigned long long)((uintptr_t)at - (uintptr_t)mod) : 0ull);
	fault_logf("       rcx=0x%llX rdx=0x%llX r8=0x%llX r9=0x%llX",
	           (unsigned long long)info->ContextRecord->Rcx, (unsigned long long)info->ContextRecord->Rdx,
	           (unsigned long long)info->ContextRecord->R8, (unsigned long long)info->ContextRecord->R9);

	// Invoker stubs hold the MethodInfo in a register, and a minidump carries no heap to read it from later.
	const DWORD64 regs[] = {info->ContextRecord->Rbx, info->ContextRecord->Rdi, info->ContextRecord->R8,
	                        info->ContextRecord->Rdx, info->ContextRecord->Rsi};
	for (DWORD64 reg : regs) {
		char method[128] = "", klass[128] = "";
		__try {
			const char* method_name = *(const char**)(reg + 0x18);
			const char* cls = *(const char**)(*(uintptr_t*)(reg + 0x20) + 0x10);
			strncpy(method, method_name, sizeof method - 1);
			strncpy(klass, cls, sizeof klass - 1);
		} __except (EXCEPTION_EXECUTE_HANDLER) {
			continue;
		}
		bool printable = method[0] && klass[0];
		for (const char* c = method; printable && *c; ++c)
			printable = *c >= 0x20 && *c < 0x7f;
		if (printable)
			fault_logf("       method? %s::%s (0x%llX)", klass, method, (unsigned long long)reg);
	}

	// Stack values that land in a module's code approximate the call chain well enough.
	uintptr_t* sp = (uintptr_t*)info->ContextRecord->Rsp;
	int shown = 0;
	for (int i = 0; i < 256 && shown < 8; ++i) {
		uintptr_t v = 0;
		__try {
			v = sp[i];
		} __except (EXCEPTION_EXECUTE_HANDLER) {
			break;
		}
		if (v < 0x10000)
			continue;
		HMODULE m = nullptr;
		if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
		                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		                        (LPCSTR)v, &m) ||
		    !m)
			continue;
		char mp[MAX_PATH] = "";
		GetModuleFileNameA(m, mp, sizeof mp);
		const char* ml = strrchr(mp, kSep);
		ml = ml ? ml + 1 : mp;
		fault_logf("       caller[%d] %s+0x%llX", shown, ml, (unsigned long long)(v - (uintptr_t)m));
		++shown;
	}
	return EXCEPTION_CONTINUE_SEARCH;
}

LONG WINAPI on_exception(PEXCEPTION_POINTERS info) {
	static thread_local bool reporting = false;
	if (reporting || info->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
		return EXCEPTION_CONTINUE_SEARCH;
	reporting = true;
	LONG result = EXCEPTION_CONTINUE_SEARCH;
	__try {
		result = report_exception(info);
	} __finally {
		reporting = false;
	}
	return result;
}

// Keep a short history for failed launches. Active files are opened without delete sharing,
// so another process cannot prune them. The stable tushonka.log path remains the current log.
void prune_stale_logs() {
	constexpr size_t kKept = 3;
	constexpr wchar_t kFault[] = L"tushonka.fault.";
	struct SavedLog {
		std::wstring name;
		uint64_t time;
	};
	std::vector<SavedLog> sessions, faults;
	WIN32_FIND_DATAW found = {};
	HANDLE h = FindFirstFileW(path_in_dir(L"tushonka.*.log").c_str(), &found);
	if (h == INVALID_HANDLE_VALUE)
		return;
	do {
		if (_wcsicmp(found.cFileName, L"tushonka.log") != 0) {
			const bool fault = _wcsnicmp(found.cFileName, kFault, wcslen(kFault)) == 0;
			// A fault log nothing was written to is sorted last, so it is the first to go
			const bool empty = fault && !found.nFileSizeLow && !found.nFileSizeHigh;
			(fault ? faults : sessions)
			    .push_back({found.cFileName, empty ? 0 : (uint64_t(found.ftLastWriteTime.dwHighDateTime) << 32) |
			                                                 found.ftLastWriteTime.dwLowDateTime});
		}
	} while (FindNextFileW(h, &found));
	FindClose(h);
	for (auto* logs : {&sessions, &faults}) {
		std::sort(logs->begin(), logs->end(), [](const auto& a, const auto& b) { return a.time > b.time; });
		for (size_t i = 0; i < logs->size(); ++i)
			if (i >= kKept || !(*logs)[i].time)
				DeleteFileW(path_in_dir((*logs)[i].name.c_str()).c_str());
	}
}

void initialize_diagnostics() {
	InitializeCriticalSection(&g_log_cs);
	// A running instance holds tushonka.log, so another one logs beside it under its process id.
	std::wstring log = path_in_dir(L"tushonka.log");
	SYSTEMTIME now{};
	GetSystemTime(&now);
	wchar_t archive[128];
	swprintf_s(archive, L"tushonka.%04u%02u%02u-%02u%02u%02u-%lu.log", now.wYear, now.wMonth, now.wDay,
	           now.wHour, now.wMinute, now.wSecond, GetCurrentProcessId());
	if (!MoveFileW(log.c_str(), path_in_dir(archive).c_str()) && GetLastError() == ERROR_SHARING_VIOLATION) {
		log = path_in_dir((L"tushonka." + std::to_wstring(GetCurrentProcessId()) + L".log").c_str());
	}
	g_log = _wfopen(log.c_str(), L"a");

	const auto fault_path =
	    path_in_dir((L"tushonka.fault." + std::to_wstring(GetCurrentProcessId()) + L".log").c_str());
	fault_log = CreateFileW(fault_path.c_str(), FILE_APPEND_DATA | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
	                        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	// An empty fault log goes away with the process. The first record written keeps it
	if (fault_log != INVALID_HANDLE_VALUE)
		keep_fault_log(false);
	prune_stale_logs();

	AddVectoredExceptionHandler(1, on_exception);
}

} // namespace loader
