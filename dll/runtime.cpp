#include "runtime.h"
#include "build_profile.h"
#include "../src/pe.h"
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace loader {
InitStage unity_stage;
InitStage game_stage;

[[noreturn]] void stop_loading(const char* reason) {
	logf("loader: %s; stopping before initialization continues", reason);
	TerminateProcess(GetCurrentProcess(), 1);
	// TerminateProcess on our own process does not return on success.
	std::abort();
}

void on_game_assembly(HMODULE ga) {
	if (game_stage.state() == InitState::Ready)
		return;
	if (!game_stage.begin())
		stop_loading("GameAssembly initialization reentered or previously failed");
	logf("sptushonka: GameAssembly.dll @ 0x%llX", (unsigned long long)(uintptr_t)ga);
	const bool ok = bridge::install(ga) && metaheader::install(ga);
	game_stage.finish(ok);
	if (!ok)
		stop_loading("GameAssembly bridge or metadata installation failed");
}

// UnityPlayer loads GameAssembly through its own LoadLibrary imports, so hooking those catches
// the module between mapping and il2cpp_init with no polling.
decltype(&LoadLibraryA) real_LoadLibraryA = nullptr;
decltype(&LoadLibraryW) real_LoadLibraryW = nullptr;
decltype(&LoadLibraryExW) real_LoadLibraryExW = nullptr;

void after_load(HMODULE h) {
	PreserveLastError preserve;
	if (game_stage.state() == InitState::Ready)
		return;
	if (h && h == GetModuleHandleW(L"GameAssembly.dll"))
		on_game_assembly(h);
}

HMODULE WINAPI hook_LoadLibraryA(LPCSTR name) {
	HMODULE h = real_LoadLibraryA(name);
	after_load(h);
	return h;
}

HMODULE WINAPI hook_LoadLibraryW(LPCWSTR name) {
	HMODULE h = real_LoadLibraryW(name);
	after_load(h);
	return h;
}

HMODULE WINAPI hook_LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags) {
	HMODULE h = real_LoadLibraryExW(name, file, flags);
	after_load(h);
	return h;
}

// UnityPlayer's only mutex is the forceSingleInstance lock. A name per process lets a second copy start.
decltype(&CreateMutexA) real_CreateMutexA = nullptr;

HANDLE WINAPI hook_CreateMutexA(LPSECURITY_ATTRIBUTES attrs, BOOL owner, LPCSTR name) {
	if (!name)
		return real_CreateMutexA(attrs, owner, name);
	char unique[MAX_PATH] = {};
	snprintf(unique, sizeof unique, "%s.%lu", name, GetCurrentProcessId());
	logf("instance: single instance lock renamed to %s", unique);
	return real_CreateMutexA(attrs, owner, unique);
}

// 1.3.5 ships GameAssembly's code sections enciphered and UnityPlayer deciphers them at player
// init, which would ruin an already decrypted image. The two calls that run that pass are replaced
// with `xor eax, eax`, the success value both call sites test for.
//
// The addresses are constants, gated on the UnityPlayer build they were taken from. `sitescan`
// recovers them for a new build, and nothing here looks for them.
constexpr uint8_t kClearEax[5] = {0x33, 0xC0, 0x0F, 0x1F, 0x00};

// A sample of GameAssembly's .text on disk. Ciphertext sits near 8 bits of entropy a byte and real
// code near 6, so this says whether the install carries a decrypted image or the shipped one.
bool game_assembly_is_decrypted() {
	FILE* f = _wfopen(path_in_dir(L"GameAssembly.dll").c_str(), L"rb");
	if (!f)
		return false;

	static uint8_t head[0x1000] = {};
	uint32_t text_raw = 0;
	bool ok = fread(head, 1, sizeof head, f) == sizeof head;
	if (ok) {
		pe::Image img;
		ok = pe::parse(img, head, sizeof head, false);
		const pe::Section* text = ok ? pe::section(img, "text") : nullptr;
		if (text)
			text_raw = text->rawptr;
		ok = text != nullptr;
	}

	double entropy = 8.0;
	if (ok && fseek(f, (long)text_raw + 0x40000, SEEK_SET) == 0) {
		static uint8_t sample[0x10000] = {};
		if (fread(sample, 1, sizeof sample, f) == sizeof sample) {
			size_t counts[256] = {};
			for (uint8_t byte : sample)
				++counts[byte];
			entropy = 0.0;
			for (size_t c : counts)
				if (c) {
					const double p = (double)c / (double)sizeof sample;
					entropy -= p * (log(p) / log(2.0));
				}
		}
	}
	fclose(f);
	logf("sptushonka: GameAssembly .text entropy %.2f, %s", entropy,
	     entropy < 7.5 ? "decrypted" : "shipped ciphertext");
	return entropy < 7.5;
}

bool neuter_section_patcher(HMODULE up) {
	if (!game_assembly_is_decrypted())
		return true;

	const uint8_t* base = (const uint8_t*)up;
	const uint32_t e = pe::rd32(base, 0x3c);
	const uint32_t stamp = pe::rd32(base, e + 8), image = pe::rd32(base, e + 24 + 56);
	if (stamp != kUnityTimeDateStamp || image != kUnitySizeOfImage) {
		logf("unityplayer: build %08X/%08X is not the one the loader carries, decipher pass left alone",
		     stamp, image);
		return false;
	}

	// Both sites are `call rel32`, and a stale address would turn the first byte of something else
	// into `xor eax, eax`.
	if (base[kDecipherCallRva] != 0xE8 || base[kDecipherVerifyRva] != 0xE8) {
		logf("unityplayer: 0x%X and 0x%X are not call sites, decipher pass left alone", kDecipherCallRva,
		     kDecipherVerifyRva);
		return false;
	}

	uint8_t original[sizeof kClearEax];
	memcpy(original, base + kDecipherCallRva, sizeof original);
	if (!write_code((uint8_t*)up + kDecipherCallRva, kClearEax, sizeof kClearEax, "decipher call"))
		return false;
	if (!write_code((uint8_t*)up + kDecipherVerifyRva, kClearEax, sizeof kClearEax, "decipher verify call")) {
		write_code((uint8_t*)up + kDecipherCallRva, original, sizeof original, "decipher rollback");
		return false;
	}
	logf("unityplayer: decipher pass disabled at 0x%X and 0x%X", kDecipherCallRva, kDecipherVerifyRva);
	return true;
}

bool hook_unity_player(HMODULE up) {
	if (unity_stage.state() == InitState::Ready)
		return true;
	if (!unity_stage.begin())
		return false;
	if (!neuter_section_patcher(up)) {
		unity_stage.finish(false);
		return false;
	}

	Import table[] = {
	    {"ADVAPI32.dll", "OpenSCManagerA", (void*)hook_OpenSCManagerA, (void**)&real_OpenSCManagerA},
	    {"ADVAPI32.dll", "OpenServiceA", (void*)hook_OpenServiceA, (void**)&real_OpenServiceA},
	    {"ADVAPI32.dll", "QueryServiceStatusEx", (void*)hook_QueryServiceStatusEx,
	     (void**)&real_QueryServiceStatusEx},
	    {"ADVAPI32.dll", "CloseServiceHandle", (void*)hook_CloseServiceHandle,
	     (void**)&real_CloseServiceHandle},
	    {"KERNEL32.dll", "LoadLibraryA", (void*)hook_LoadLibraryA, (void**)&real_LoadLibraryA},
	    {"KERNEL32.dll", "LoadLibraryW", (void*)hook_LoadLibraryW, (void**)&real_LoadLibraryW},
	    {"KERNEL32.dll", "LoadLibraryExW", (void*)hook_LoadLibraryExW, (void**)&real_LoadLibraryExW},
	    {"KERNEL32.dll", "CreateMutexA", (void*)hook_CreateMutexA, (void**)&real_CreateMutexA},
	    {"KERNEL32.dll", "GetProcAddress", (void*)bridge::hook_player_GetProcAddress,
	     (void**)&bridge::real_player_GetProcAddress},
	};
	const bool ok = hook_imports(up, "unityplayer", table, 9) == 9;
	unity_stage.finish(ok);
	return ok;
}

// UnityPlayer is occasionally not in the module list yet when DllMain runs.
DWORD WINAPI retry_hook(LPVOID) {
	for (int i = 0; i < 2000; ++i) {
		HMODULE up = GetModuleHandleW(L"UnityPlayer.dll");
		if (up) {
			if (!hook_unity_player(up))
				stop_loading("UnityPlayer hook installation failed");
			return 0;
		}
		Sleep(1);
	}
	stop_loading("UnityPlayer.dll did not appear before the startup timeout");
}

// GameAssembly is not mapped yet at attach, so the two fields are read off the file.
bool game_assembly_build(uint32_t& stamp, uint32_t& image) {
	FILE* f = _wfopen(path_in_dir(L"GameAssembly.dll").c_str(), L"rb");
	if (!f)
		return false;
	uint8_t head[0x400] = {};
	const size_t got = fread(head, 1, sizeof head, f);
	fclose(f);
	if (got < sizeof head || *(uint16_t*)head != IMAGE_DOS_SIGNATURE)
		return false;
	const uint32_t nt = pe::rd32(head, 0x3c);
	if (nt > sizeof head - 0x54 || pe::rd32(head, nt) != IMAGE_NT_SIGNATURE)
		return false;
	stamp = pe::rd32(head, nt + 8);
	image = pe::rd32(head, nt + 0x50);
	return true;
}

// BepInEx and the doorstop alone are any modded install, the plugin folder is ours.
bool spt_is_installed() {
	const DWORD attrs = GetFileAttributesW(path_in_dir(L"BepInEx\\plugins\\sptushonka").c_str());
	return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

// Refusing before anything is hooked keeps the BattlEye gate and the metadata rewrite out of every
// install this loader was not built for. The bootstrap stops on a refusal.
bool install_is_ours(std::string& why) {
	if (!spt_is_installed()) {
		why = "SPT is not installed here, no BepInEx\\plugins\\sptushonka beside the game";
		return false;
	}

	uint32_t stamp = 0, image = 0;
	if (!game_assembly_build(stamp, image)) {
		why = "GameAssembly.dll is missing or could not be read";
		return false;
	}

	if (stamp != kClientTimeDateStamp || image != kClientSizeOfImage) {
		// The build this loader wants is deliberately left out, a refusal is not a pointer to it.
		char text[128] = {};
		snprintf(text, sizeof text, "this client is %08X/%08X and is not the one SPT ships for", stamp,
		         image);
		why = text;
		return false;
	}

	return true;
}

} // namespace loader
