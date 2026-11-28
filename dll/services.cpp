#include "runtime.h"
#include <cctype>
#include <cstring>

namespace loader {
// UnityPlayer aborts before il2cpp starts unless the BattlEye service reports running. A
// fake service handle is handed back for that one name, everything else passes through.
SC_HANDLE const kFakeScm = (SC_HANDLE)(uintptr_t)0x7E5701;
SC_HANDLE const kFakeSvc = (SC_HANDLE)(uintptr_t)0x7E5702;

decltype(&OpenSCManagerA) real_OpenSCManagerA = nullptr;
decltype(&OpenServiceA) real_OpenServiceA = nullptr;
decltype(&QueryServiceStatusEx) real_QueryServiceStatusEx = nullptr;
decltype(&CloseServiceHandle) real_CloseServiceHandle = nullptr;

bool is_battleye(const char* name) {
	if (!name)
		return false;
	char low[128] = {};
	for (size_t i = 0; i + 1 < sizeof(low) && name[i]; ++i)
		low[i] = (char)tolower((unsigned char)name[i]);
	return strstr(low, "battleye") != nullptr || strstr(low, "beservice") != nullptr;
}

SC_HANDLE WINAPI hook_OpenSCManagerA(LPCSTR machine, LPCSTR db, DWORD access) {
	SC_HANDLE h = real_OpenSCManagerA ? real_OpenSCManagerA(machine, db, access) : nullptr;
	return h ? h : kFakeScm;
}

SC_HANDLE WINAPI hook_OpenServiceA(SC_HANDLE scm, LPCSTR name, DWORD access) {
	if (is_battleye(name)) {
		// UnityPlayer keeps polling the service, so only the first answer is logged
		static std::atomic<bool> logged{false};
		if (!logged.exchange(true))
			logf("battleye: %s was asked for, answering running", name);
		return kFakeSvc;
	}
	if (scm == kFakeScm)
		return nullptr;
	return real_OpenServiceA ? real_OpenServiceA(scm, name, access) : nullptr;
}

BOOL WINAPI hook_QueryServiceStatusEx(SC_HANDLE svc, SC_STATUS_TYPE level, LPBYTE buf, DWORD cb,
                                      LPDWORD needed) {
	if (svc != kFakeSvc) {
		return real_QueryServiceStatusEx ? real_QueryServiceStatusEx(svc, level, buf, cb, needed) : FALSE;
	}
	if (needed)
		*needed = sizeof(SERVICE_STATUS_PROCESS);
	if (!buf || cb < sizeof(SERVICE_STATUS_PROCESS)) {
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	SERVICE_STATUS_PROCESS* s = (SERVICE_STATUS_PROCESS*)buf;
	ZeroMemory(s, sizeof *s);
	s->dwServiceType = SERVICE_WIN32_OWN_PROCESS;
	s->dwCurrentState = SERVICE_RUNNING;
	s->dwControlsAccepted = SERVICE_ACCEPT_STOP;
	s->dwProcessId = GetCurrentProcessId();
	return TRUE;
}

BOOL WINAPI hook_CloseServiceHandle(SC_HANDLE h) {
	if (h == kFakeScm || h == kFakeSvc)
		return TRUE;
	return real_CloseServiceHandle ? real_CloseServiceHandle(h) : FALSE;
}

} // namespace loader
