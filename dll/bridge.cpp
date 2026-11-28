#include "runtime.h"
#include "build_profile.h"
#include "../src/pe.h"
#include <cstring>

namespace loader {
// 1.3.5 randomised every GameAssembly export name, so the player resolves il2cpp's entry points by
// 64 character names and Doorstop, which waits for a lookup of "il2cpp_init", never fires. Asking
// again under the name it watches starts it, and answering its own lookup gives it the real entry
// point to call once it has loaded BepInEx. `tools/exportmap` recovers the addresses.
namespace bridge {

uint8_t* g_game_assembly = nullptr;
FARPROC g_doorstop_init = nullptr;
bool g_asked = false;

decltype(&GetProcAddress) real_player_GetProcAddress = nullptr;
decltype(&GetProcAddress) real_doorstop_GetProcAddress = nullptr;
void** g_player_slot = nullptr;

FARPROC WINAPI hook_player_GetProcAddress(HMODULE module, LPCSTR name);

// Doorstop replaces the same import slot after the loader does, so the live chain runs through its
// hook and the value saved here is the one below it. Reaching Doorstop means calling the slot, and
// taking the slot only when something else owns it keeps this from calling itself.
decltype(&GetProcAddress) above_us() {
	if (!g_player_slot)
		return real_player_GetProcAddress;
	const auto in_slot = (decltype(&GetProcAddress))*g_player_slot;
	if (!in_slot || in_slot == &hook_player_GetProcAddress)
		return real_player_GetProcAddress;
	return in_slot;
}

// The player hands il2cpp a UTF-16 domain name, so the entry point Doorstop watches for is never the
// one it calls. Both variants convert the name and run the same init, so this one takes the call,
// lets Doorstop load BepInEx through the name it does watch, and keeps the player's result.
int __fastcall init_through_doorstop(const wchar_t* /*domain*/) {
	if (g_doorstop_init)
		return ((int(__fastcall*)(const char*))g_doorstop_init)("IL2CPP Root Domain");
	return ((int(__fastcall*)(const char*))(g_game_assembly + kIl2CppInitRva))("IL2CPP Root Domain");
}

// The runtime binds Il2CppInterop's DllImports by name, so its own lookups need answering too.
decltype(&GetProcAddress) real_clr_GetProcAddress = nullptr;

FARPROC WINAPI hook_clr_GetProcAddress(HMODULE module, LPCSTR name) {
	const auto known = recovered(module, name, "the runtime");
	if (known.known)
		return known.address;
	return real_clr_GetProcAddress(module, name);
}

void install_clr(HMODULE clr) {
	static InitStage stage;
	if (!clr || stage.state() == InitState::Ready)
		return;
	if (!stage.begin())
		stop_loading("CoreCLR bridge initialization reentered or previously failed");

	Import table[] = {
	    {"KERNEL32.dll", "GetProcAddress", (void*)hook_clr_GetProcAddress, (void**)&real_clr_GetProcAddress},
	};
	const bool ok = hook_imports(clr, "coreclr", table, 1) == 1;
	stage.finish(ok);
	if (!ok)
		stop_loading("CoreCLR bridge installation failed");
}

FARPROC WINAPI hook_player_GetProcAddress(HMODULE module, LPCSTR name) {
	// Doorstop looks up the originals behind the names it hooks, and this build exports none of them.
	const auto known = recovered(module, name, "the player");
	if (known.known)
		return known.address;

	const FARPROC addr = real_player_GetProcAddress(module, name);
	PreserveLastError preserve;
	if (!g_game_assembly || (uint8_t*)module != g_game_assembly || !addr)
		return addr;

	const bool is_init = (uint8_t*)addr == g_game_assembly + kIl2CppInitRva;
	const bool is_utf16 = (uint8_t*)addr == g_game_assembly + kIl2CppInitUtf16Rva;
	if (!is_init && !is_utf16)
		return addr;

	if (!g_asked) {
		g_asked = true;
		FARPROC hooked = above_us()(module, "il2cpp_init");

		// Doorstop may have taken a different module's import slot, so its hook is called directly
		// when the player's slot did not reach it.
		if (!hooked || (uint8_t*)hooked == g_game_assembly + kIl2CppInitRva) {
			const HMODULE ds = GetModuleHandleA("winhttp.dll");
			const uint8_t* base = (const uint8_t*)ds;
			const uint32_t e = base ? pe::rd32(base, 0x3c) : 0;
			if (base && pe::rd32(base, e + 8) == kDoorstopStamp &&
			    pe::rd32(base, e + 24 + 56) == kDoorstopSizeOfImage) {
				const auto direct = (decltype(&GetProcAddress))(base + kDoorstopHookRva);
				hooked = direct(module, "il2cpp_init");
				logf("doorstop: called its hook directly, answered %p", (void*)hooked);
			} else {
				logf("doorstop: winhttp.dll is not the build the loader knows, hook not called");
			}
		}

		if (hooked && (uint8_t*)hooked != g_game_assembly + kIl2CppInitRva) {
			g_doorstop_init = hooked;
			logf("doorstop: it took il2cpp_init and answered %p", (void*)hooked);
		} else {
			logf("doorstop: it did not take il2cpp_init, answered %p", (void*)hooked);
		}
	}
	if (is_utf16) {
		logf("doorstop: the player took il2cpp_init_utf16, routed through %s",
		     g_doorstop_init ? "Doorstop" : "the real entry point");
		return (FARPROC)&init_through_doorstop;
	}
	return g_doorstop_init ? g_doorstop_init : addr;
}

// Doorstop resolves the original behind the name, which this build does not export.
FARPROC WINAPI hook_doorstop_GetProcAddress(HMODULE module, LPCSTR name) {
	const auto known = recovered(module, name, "doorstop");
	if (known.known) {
		logf("doorstop: answered its %s lookup with %p", name, (void*)known.address);
		return known.address;
	}

	// Doorstop loads CoreCLR itself, and this is where its handle first shows up.
	const FARPROC addr = real_doorstop_GetProcAddress(module, name);
	PreserveLastError preserve;
	if (name && !IS_INTRESOURCE(name) && strncmp(name, "coreclr_", 8) == 0)
		install_clr(module);
	return addr;
}

bool install(HMODULE ga) {
	g_game_assembly = (uint8_t*)ga;
	if (!build_thunks())
		return false;
	g_player_slot = find_iat_slot(GetModuleHandleA("UnityPlayer.dll"), "KERNEL32.dll", "GetProcAddress");
	logf("doorstop: the player's GetProcAddress slot is %p, holding %p", (void*)g_player_slot,
	     g_player_slot ? *g_player_slot : nullptr);

	const HMODULE doorstop = GetModuleHandleA("winhttp.dll");
	if (!doorstop) {
		logf("doorstop: winhttp.dll is not loaded, BepInEx will not start");
		return false;
	}
	Import table[] = {
	    {"KERNEL32.dll", "GetProcAddress", (void*)hook_doorstop_GetProcAddress,
	     (void**)&real_doorstop_GetProcAddress},
	};
	return hook_imports(doorstop, "doorstop", table, 1) == 1;
}

} // namespace bridge

} // namespace loader
