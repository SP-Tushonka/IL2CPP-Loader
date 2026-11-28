#include "runtime.h"

namespace loader {
wchar_t g_dir[32768] = {};

std::wstring path_in_dir(const wchar_t* leaf) {
	std::wstring p(g_dir);
	if (!p.empty() && p.back() != kSep)
		p += kSep;
	return p + leaf;
}

bool host_is_game() {
	const wchar_t* leaf = wcsrchr(g_dir, L'\\');
	return leaf && _wcsicmp(leaf + 1, L"EscapeFromTarkov.exe") == 0;
}

} // namespace loader

using namespace loader;

BOOL APIENTRY DllMain(HMODULE /*mod*/, DWORD reason, LPVOID) {
	if (reason != DLL_PROCESS_ATTACH)
		return TRUE;
	// The static CRT and fault reporter's TLS need thread attach/detach notifications.
	resolve_forwards();

	// The crash handler beside the game picks this DLL up too and only needs the forwards.
	const DWORD length = GetModuleFileNameW(nullptr, g_dir, _countof(g_dir));
	if (!length || length >= _countof(g_dir))
		return FALSE;
	if (!host_is_game())
		return TRUE;
	wchar_t* slash = wcsrchr(g_dir, L'\\');
	if (slash)
		*slash = 0;

	initialize_diagnostics();
	std::string why;
	if (!install_is_ours(why)) {
		// Terminate rather than return, so a loader on a client it was not built for stops the game
		// instead of leaving it half patched. The log line is the only explanation there is.
		logf("%s, the game is being stopped", why.c_str());
		TerminateProcess(GetCurrentProcess(), 1);
		return TRUE;
	}

	HMODULE up = GetModuleHandleW(L"UnityPlayer.dll");
	if (up) {
		if (!hook_unity_player(up))
			stop_loading("UnityPlayer hook installation failed");
	} else {
		HANDLE worker = CreateThread(nullptr, 0, retry_hook, nullptr, 0, nullptr);
		if (!worker)
			stop_loading("could not start the UnityPlayer lookup thread");
		CloseHandle(worker); // Never wait for a thread from DllMain.
	}
	return TRUE;
}
