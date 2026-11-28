#include "runtime.h"

// The exports are jump stubs in forward.asm, each through one slot of this table. The slots
// are filled from the system version.dll at attach, so no copy of it sits beside the game.
extern "C" void* g_forward[17] = {};
extern "C" uintptr_t missing_export() {
	return 0;
}

#pragma comment(linker, "/export:GetFileVersionInfoA")
#pragma comment(linker, "/export:GetFileVersionInfoByHandle")
#pragma comment(linker, "/export:GetFileVersionInfoExA")
#pragma comment(linker, "/export:GetFileVersionInfoExW")
#pragma comment(linker, "/export:GetFileVersionInfoSizeA")
#pragma comment(linker, "/export:GetFileVersionInfoSizeExA")
#pragma comment(linker, "/export:GetFileVersionInfoSizeExW")
#pragma comment(linker, "/export:GetFileVersionInfoSizeW")
#pragma comment(linker, "/export:GetFileVersionInfoW")
#pragma comment(linker, "/export:VerFindFileA")
#pragma comment(linker, "/export:VerFindFileW")
#pragma comment(linker, "/export:VerInstallFileA")
#pragma comment(linker, "/export:VerInstallFileW")
#pragma comment(linker, "/export:VerLanguageNameA")
#pragma comment(linker, "/export:VerLanguageNameW")
#pragma comment(linker, "/export:VerQueryValueA")
#pragma comment(linker, "/export:VerQueryValueW")

namespace loader {
const char* const kForwardNames[17] = {
    "GetFileVersionInfoA",
    "GetFileVersionInfoByHandle",
    "GetFileVersionInfoExA",
    "GetFileVersionInfoExW",
    "GetFileVersionInfoSizeA",
    "GetFileVersionInfoSizeExA",
    "GetFileVersionInfoSizeExW",
    "GetFileVersionInfoSizeW",
    "GetFileVersionInfoW",
    "VerFindFileA",
    "VerFindFileW",
    "VerInstallFileA",
    "VerInstallFileW",
    "VerLanguageNameA",
    "VerLanguageNameW",
    "VerQueryValueA",
    "VerQueryValueW",
};

void resolve_forwards() {
	wchar_t sys[MAX_PATH] = {};
	const UINT length = GetSystemDirectoryW(sys, _countof(sys));
	HMODULE real = nullptr;
	if (length && length + _countof(L"\\version.dll") <= _countof(sys)) {
		wcscat_s(sys, L"\\version.dll");
		// Keep the system-directory route: Wine provides its builtin version DLL here.
		// Moving this out of attach requires validating the first export call on both hosts.
		real = LoadLibraryW(sys);
	}
	for (int i = 0; i < 17; ++i) {
		void* fn = real ? (void*)GetProcAddress(real, kForwardNames[i]) : nullptr;
		g_forward[i] = fn ? fn : (void*)missing_export;
	}
}

} // namespace loader
