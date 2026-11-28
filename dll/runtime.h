#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <windows.h>
#include <winsvc.h>
#include <atomic>
#include <cstdint>
#include <string>

namespace loader {
inline constexpr char kSep = '\\';
extern wchar_t g_dir[32768];
std::wstring path_in_dir(const wchar_t* leaf);
void logf(const char* format, ...);
void initialize_diagnostics();
void resolve_forwards();
bool install_is_ours(std::string& why);
bool hook_unity_player(HMODULE module);
DWORD WINAPI retry_hook(LPVOID);

// No blocking waits here: initialization can run beneath the OS loader lock.
enum class InitState { NotStarted, Installing, Ready, Failed };
class InitStage {
	std::atomic<InitState> state_{InitState::NotStarted};

public:
	InitState state() const {
		return state_.load(std::memory_order_acquire);
	}
	bool begin() {
		auto expected = InitState::NotStarted;
		return state_.compare_exchange_strong(expected, InitState::Installing);
	}
	void finish(bool success) {
		state_.store(success ? InitState::Ready : InitState::Failed, std::memory_order_release);
	}
};

class PreserveLastError {
	DWORD error_ = GetLastError();

public:
	~PreserveLastError() {
		SetLastError(error_);
	}
};

[[noreturn]] void stop_loading(const char* reason);

struct Import {
	const char* dll;
	const char* name;
	void* hook;
	void** real;
};
int hook_imports(HMODULE module, const char* tag, Import* table, int count);
void** find_iat_slot(HMODULE module, const char* dll, const char* name, void* replacement = nullptr);
bool write_ptr(void** slot, void* value);
bool write_code(void* at, const void* bytes, size_t size, const char* what);

extern decltype(&OpenSCManagerA) real_OpenSCManagerA;
extern decltype(&OpenServiceA) real_OpenServiceA;
extern decltype(&QueryServiceStatusEx) real_QueryServiceStatusEx;
extern decltype(&CloseServiceHandle) real_CloseServiceHandle;
SC_HANDLE WINAPI hook_OpenSCManagerA(LPCSTR, LPCSTR, DWORD);
SC_HANDLE WINAPI hook_OpenServiceA(SC_HANDLE, LPCSTR, DWORD);
BOOL WINAPI hook_QueryServiceStatusEx(SC_HANDLE, SC_STATUS_TYPE, LPBYTE, DWORD, LPDWORD);
BOOL WINAPI hook_CloseServiceHandle(SC_HANDLE);

namespace metaheader {
bool install(HMODULE);
}
namespace bridge {
extern uint8_t* g_game_assembly;
extern decltype(&GetProcAddress) real_player_GetProcAddress;
FARPROC WINAPI hook_player_GetProcAddress(HMODULE, LPCSTR);
bool install(HMODULE);
bool build_thunks();
struct Lookup {
	bool known;
	FARPROC address;
};
Lookup recovered(HMODULE module, LPCSTR name, const char* who);
void wrap_icall_lookups(FARPROC* table);
} // namespace bridge
} // namespace loader
