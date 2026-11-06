#define _CRT_SECURE_NO_WARNINGS
// version.dll proxy. UnityPlayer imports it before BepInEx's winhttp doorstop and long before
// GameAssembly, which is the window the BattlEye gate and the metadata patches need. The only
// patched file on disk is global-metadata.dat, the loader is adjusted in memory to read it.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include "../src/pe.h"

// The exports are jump stubs in forward.asm, each through one slot of this table. The slots
// are filled from the system version.dll at attach, so no copy of it sits beside the game.
extern "C" void* g_forward[17] = {};
extern "C" uintptr_t missing_export() { return 0; }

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

namespace {

const char* const kForwardNames[17] = {
    "GetFileVersionInfoA", "GetFileVersionInfoByHandle", "GetFileVersionInfoExA",
    "GetFileVersionInfoExW", "GetFileVersionInfoSizeA", "GetFileVersionInfoSizeExA",
    "GetFileVersionInfoSizeExW", "GetFileVersionInfoSizeW", "GetFileVersionInfoW",
    "VerFindFileA", "VerFindFileW", "VerInstallFileA", "VerInstallFileW",
    "VerLanguageNameA", "VerLanguageNameW", "VerQueryValueA", "VerQueryValueW",
};

constexpr char kSep = '\\';

char             g_dir[MAX_PATH] = {};
FILE*            g_log = nullptr;
CRITICAL_SECTION g_log_cs;
bool             g_hooked = false;
bool             g_patched = false;

void logf(const char* fmt, ...) {
    if (!g_log) return;
    EnterCriticalSection(&g_log_cs);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fputc('\n', g_log);
    fflush(g_log);
    LeaveCriticalSection(&g_log_cs);
}

std::string path_in_dir(const char* leaf) {
    std::string p(g_dir);
    if (!p.empty() && p.back() != kSep) p += kSep;
    return p + leaf;
}

void resolve_forwards() {
    wchar_t sys[MAX_PATH] = {};
    GetSystemDirectoryW(sys, MAX_PATH);
    wcscat(sys, L"\\version.dll");
    HMODULE real = LoadLibraryW(sys);
    for (int i = 0; i < 17; ++i) {
        void* fn = real ? (void*)GetProcAddress(real, kForwardNames[i]) : nullptr;
        g_forward[i] = fn ? fn : (void*)missing_export;
    }
}

struct Import {
    const char* dll;
    const char* name;
    void*       hook;
    void**      real;
};

bool write_ptr(void** slot, void* value) {
    DWORD old = 0;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old)) return false;
    *slot = value;
    VirtualProtect(slot, sizeof(void*), old, &old);
    return true;
}

// Swaps entries in one module's import table only. Every other module keeps the real APIs.
int hook_imports(HMODULE mod, const char* tag, Import* table, int count) {
    uint8_t*          base = (uint8_t*)mod;
    IMAGE_DOS_HEADER* dos  = (IMAGE_DOS_HEADER*)base;
    IMAGE_NT_HEADERS* nt   = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) return 0;

    int done = 0;
    for (IMAGE_IMPORT_DESCRIPTOR* imp = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress);
         imp->Name; ++imp) {
        const char* dll = (const char*)(base + imp->Name);
        DWORD names = imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk;
        IMAGE_THUNK_DATA* thunk = (IMAGE_THUNK_DATA*)(base + names);
        IMAGE_THUNK_DATA* iat   = (IMAGE_THUNK_DATA*)(base + imp->FirstThunk);
        for (; thunk->u1.AddressOfData; ++thunk, ++iat) {
            if (IMAGE_SNAP_BY_ORDINAL(thunk->u1.Ordinal)) continue;
            const char* fn = ((IMAGE_IMPORT_BY_NAME*)(base + thunk->u1.AddressOfData))->Name;
            for (int k = 0; k < count; ++k) {
                if (_stricmp(dll, table[k].dll) != 0 || strcmp(fn, table[k].name) != 0) continue;
                *table[k].real = (void*)iat->u1.Function;
                if (write_ptr((void**)&iat->u1.Function, table[k].hook)) ++done;
            }
        }
    }
    logf("%s: %d/%d imports hooked", tag, done, count);
    return done;
}

// UnityPlayer aborts before il2cpp starts unless the BattlEye service reports running. A
// fake service handle is handed back for that one name, everything else passes through.
SC_HANDLE const kFakeScm = (SC_HANDLE)(uintptr_t)0x7E5701;
SC_HANDLE const kFakeSvc = (SC_HANDLE)(uintptr_t)0x7E5702;

decltype(&OpenSCManagerA)       real_OpenSCManagerA       = nullptr;
decltype(&OpenServiceA)         real_OpenServiceA         = nullptr;
decltype(&QueryServiceStatusEx) real_QueryServiceStatusEx = nullptr;
decltype(&CloseServiceHandle)   real_CloseServiceHandle   = nullptr;

bool is_battleye(const char* name) {
    if (!name) return false;
    char low[128] = {};
    for (size_t i = 0; i + 1 < sizeof(low) && name[i]; ++i) low[i] = (char)tolower((unsigned char)name[i]);
    return strstr(low, "battleye") != nullptr || strstr(low, "beservice") != nullptr;
}

SC_HANDLE WINAPI hook_OpenSCManagerA(LPCSTR machine, LPCSTR db, DWORD access) {
    SC_HANDLE h = real_OpenSCManagerA ? real_OpenSCManagerA(machine, db, access) : nullptr;
    return h ? h : kFakeScm;
}

SC_HANDLE WINAPI hook_OpenServiceA(SC_HANDLE scm, LPCSTR name, DWORD access) {
    if (is_battleye(name)) {
        logf("battleye: %s was asked for, answering running", name);
        return kFakeSvc;
    }
    if (scm == kFakeScm) return nullptr;
    return real_OpenServiceA ? real_OpenServiceA(scm, name, access) : nullptr;
}

BOOL WINAPI hook_QueryServiceStatusEx(SC_HANDLE svc, SC_STATUS_TYPE level, LPBYTE buf, DWORD cb, LPDWORD needed) {
    if (svc != kFakeSvc) {
        return real_QueryServiceStatusEx ? real_QueryServiceStatusEx(svc, level, buf, cb, needed) : FALSE;
    }
    if (needed) *needed = sizeof(SERVICE_STATUS_PROCESS);
    if (!buf || cb < sizeof(SERVICE_STATUS_PROCESS)) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    SERVICE_STATUS_PROCESS* s = (SERVICE_STATUS_PROCESS*)buf;
    ZeroMemory(s, sizeof *s);
    s->dwServiceType      = SERVICE_WIN32_OWN_PROCESS;
    s->dwCurrentState     = SERVICE_RUNNING;
    s->dwControlsAccepted = SERVICE_ACCEPT_STOP;
    s->dwProcessId        = GetCurrentProcessId();
    return TRUE;
}

BOOL WINAPI hook_CloseServiceHandle(SC_HANDLE h) {
    if (h == kFakeScm || h == kFakeSvc) return TRUE;
    return real_CloseServiceHandle ? real_CloseServiceHandle(h) : FALSE;
}

// Five sites make the loader accept a plain v31 image. The format gate is forced, both cipher
// stages become no-ops, and the type definition field table is redirected to an identity table.
// All are found by signature and only applied when every one matches exactly once.
constexpr int W = -1;

const int kVersionGate[] = {0x44, 0x8b, 0xc3, 0x48, 0x8d, 0x4c, 0x24, W, 0xe8, W, W, W, W,
                            0x84, 0xc0, 0x75, 0x07, 0x32, 0xdb, 0xe9};
const int kCipher2[]     = {0x0f, 0xb6, 0x0c, 0x02, 0x30, 0x08, 0x48, 0x8d, 0x40, 0x01,
                            0x48, 0x83, 0xef, 0x01, 0x75, 0xf0};
const int kFldAccessor[] = {0x48, 0x63, 0xc2, 0x48, 0x8d, 0x15, W, W, W, W,
                            0x8b, 0x04, 0x82, 0x89, 0x01, 0xc3};
const int kCipher1[]     = {0xe8, W,    W,    W,    W,    0x48, 0x8b, 0x05, W,    W,
                            W,    W,    0x83, 0x78, 0x04, 0x00, 0x0f, 0x8c, W,    W,
                            W,    W,    0x81, 0x78, 0x04, 0x00, 0x01, 0x00, 0x00};

// Canonical Il2CppTypeDefinition field offsets. 16 x u32, 8 x u16, 2 x u32.
const uint32_t kIdentityFieldTable[26] = {
    0x00, 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 0x2c, 0x30,
    0x34, 0x38, 0x3c, 0x40, 0x42, 0x44, 0x46, 0x48, 0x4a, 0x4c, 0x4e, 0x50, 0x54};

int64_t find_unique(const uint8_t* base, size_t lo, size_t hi, const int* pat, int len) {
    int64_t first = -1;
    int     count = 0;
    for (size_t i = lo; i + len <= hi; ++i) {
        bool ok = true;
        for (int k = 0; k < len; ++k) {
            if (pat[k] >= 0 && base[i + k] != (uint8_t)pat[k]) { ok = false; break; }
        }
        if (!ok) continue;
        if (first < 0) first = (int64_t)i;
        if (++count > 1) return -1;
    }
    return count == 1 ? first : -1;
}

bool write_code(void* at, const void* bytes, size_t n, const char* what) {
    DWORD old = 0;
    if (!VirtualProtect(at, n, PAGE_EXECUTE_READWRITE, &old)) {
        logf("patch: VirtualProtect failed for %s (err %lu)", what, GetLastError());
        return false;
    }
    memcpy(at, bytes, n);
    VirtualProtect(at, n, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, n);
    return true;
}

// Zero run in .rdata that receives the identity table.
int64_t find_scratch(const uint8_t* base, const pe::Image& img) {
    const pe::Section* rdata = pe::section(img, "rdata");
    if (!rdata) return -1;
    size_t lo = 0, hi = 0;
    pe::range(img, *rdata, lo, hi);
    size_t run = 0, start = 0;
    for (size_t i = lo; i < hi; ++i) {
        if (base[i] != 0) { run = 0; continue; }
        if (!run) start = i;
        if (++run >= 128) return (int64_t)start;
    }
    return -1;
}

void patch_game_assembly(HMODULE ga) {
    uint8_t* base = (uint8_t*)ga;
    pe::Image img;
    if (!pe::parse(img, base, 0x8000000, true)) {
        logf("patch: GameAssembly PE parse failed");
        return;
    }
    const pe::Section* text = pe::section(img, "text");
    if (!text) {
        logf("patch: no .text section");
        return;
    }
    size_t lo = 0, hi = 0;
    pe::range(img, *text, lo, hi);

    const int64_t vg = find_unique(base, lo, hi, kVersionGate, 20);
    const int64_t c2 = find_unique(base, lo, hi, kCipher2, 16);
    const int64_t fa = find_unique(base, lo, hi, kFldAccessor, 16);
    const int64_t c1 = find_unique(base, lo, hi, kCipher1, 29);
    const int64_t scratch = find_scratch(base, img);
    logf("patch: sites versiongate=0x%llX cipher2=0x%llX fld_lea=0x%llX cipher1=0x%llX scratch=0x%llX",
         (long long)vg, (long long)c2, (long long)fa, (long long)c1, (long long)scratch);
    if (vg < 0 || c2 < 0 || fa < 0 || c1 < 0 || scratch < 0) {
        logf("patch: a site is missing or ambiguous, nothing applied");
        return;
    }

    const uint8_t jmp1[1] = {0xEB};
    const uint8_t nop2[2] = {0x90, 0x90};
    const uint8_t nop5[5] = {0x90, 0x90, 0x90, 0x90, 0x90};
    write_code(base + vg + 15, jmp1, 1, "version gate");
    write_code(base + c2 + 4, nop2, 2, "cipher stage 2");
    write_code(base + c1, nop5, 5, "cipher stage 1");
    write_code(base + scratch, kIdentityFieldTable, sizeof kIdentityFieldTable, "identity table");

    // rip relative, measured from the end of the 4 byte operand.
    const int64_t lea_disp = fa + 6;
    const int32_t disp = (int32_t)(scratch - (lea_disp + 4));
    write_code(base + lea_disp, &disp, 4, "field table lea");
    logf("patch: GameAssembly accepts a canonical v31 image");
}

// The file on disk is canonical v31 for Cpp2IL. GameAssembly rejects that header, wants the
// pairs as (size, offset) and XORs the first 0x200 bytes against the next 0x200 before it
// reads anything. It reads the whole file with one ReadFile, so the header is rewritten in
// that buffer and nothing else exists on disk.
constexpr uint32_t kV31Sanity = 0xFAB11BAF;

decltype(&CreateFileW) real_CreateFileW = nullptr;
decltype(&ReadFile)    real_ReadFile    = nullptr;
HANDLE                 g_metadata_handle = INVALID_HANDLE_VALUE;

bool leaf_is_metadata(const wchar_t* path) {
    if (!path) return false;
    const wchar_t* leaf = wcsrchr(path, (wchar_t)kSep);
    leaf = leaf ? leaf + 1 : path;
    return _wcsicmp(leaf, L"global-metadata.dat") == 0;
}

void header_to_native(uint8_t* b) {
    uint32_t* w = (uint32_t*)b;
    w[0] = 0;
    w[1] = 0;
    for (int i = 0; i < 31; ++i) {
        const uint32_t offset = w[2 + i * 2];
        w[2 + i * 2] = w[3 + i * 2];
        w[3 + i * 2] = offset;
    }
    for (size_t i = 0; i < 0x200; ++i) b[i] ^= b[i + 0x200];
}

HANDLE WINAPI hook_CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                               DWORD disp, DWORD flags, HANDLE tmpl) {
    HANDLE h = real_CreateFileW(name, access, share, sa, disp, flags, tmpl);
    if (h != INVALID_HANDLE_VALUE && leaf_is_metadata(name)) g_metadata_handle = h;
    return h;
}

BOOL WINAPI hook_ReadFile(HANDLE h, LPVOID buf, DWORD count, LPDWORD read, LPOVERLAPPED overlapped) {
    BOOL ok = real_ReadFile(h, buf, count, read, overlapped);
    if (!ok || h != g_metadata_handle) return ok;
    g_metadata_handle = INVALID_HANDLE_VALUE;
    const DWORD got = read ? *read : 0;
    if (got < 0x400 || *(uint32_t*)buf != kV31Sanity) {
        logf("metadata: first read is %lu bytes and not a v31 image, left as is", got);
        return ok;
    }
    header_to_native((uint8_t*)buf);
    logf("metadata: v31 header rewritten in memory for GameAssembly (%lu bytes read)", got);
    return ok;
}

bool metadata_is_v31() {
    const std::string path = path_in_dir("EscapeFromTarkov_Data\\il2cpp_data\\Metadata\\global-metadata.dat");
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return false;
    uint32_t magic = 0;
    const bool ok = fread(&magic, 1, 4, f) == 4;
    fclose(f);
    return ok && magic == kV31Sanity;
}

void on_game_assembly(HMODULE ga) {
    if (g_patched) return;
    g_patched = true;
    logf("sptushonka: GameAssembly.dll @ 0x%llX", (unsigned long long)(uintptr_t)ga);
    if (!metadata_is_v31()) {
        logf("metadata: global-metadata.dat is not a v31 image, loader left stock");
        return;
    }
    Import table[] = {
        {"KERNEL32.dll", "CreateFileW", (void*)hook_CreateFileW, (void**)&real_CreateFileW},
        {"KERNEL32.dll", "ReadFile",    (void*)hook_ReadFile,    (void**)&real_ReadFile},
    };
    hook_imports(ga, "metadata", table, 2);
    patch_game_assembly(ga);
}

// UnityPlayer loads GameAssembly through its own LoadLibrary imports, so hooking those catches
// the module between mapping and il2cpp_init with no polling.
decltype(&LoadLibraryA)   real_LoadLibraryA   = nullptr;
decltype(&LoadLibraryW)   real_LoadLibraryW   = nullptr;
decltype(&LoadLibraryExW) real_LoadLibraryExW = nullptr;

void after_load(HMODULE h) {
    if (h && h == GetModuleHandleW(L"GameAssembly.dll")) on_game_assembly(h);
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
    if (!name) return real_CreateMutexA(attrs, owner, name);
    char unique[MAX_PATH] = {};
    snprintf(unique, sizeof unique, "%s.%lu", name, GetCurrentProcessId());
    logf("instance: single instance lock renamed to %s", unique);
    return real_CreateMutexA(attrs, owner, unique);
}

void hook_unity_player(HMODULE up) {
    Import table[] = {
        {"ADVAPI32.dll", "OpenSCManagerA",       (void*)hook_OpenSCManagerA,       (void**)&real_OpenSCManagerA},
        {"ADVAPI32.dll", "OpenServiceA",         (void*)hook_OpenServiceA,         (void**)&real_OpenServiceA},
        {"ADVAPI32.dll", "QueryServiceStatusEx", (void*)hook_QueryServiceStatusEx, (void**)&real_QueryServiceStatusEx},
        {"ADVAPI32.dll", "CloseServiceHandle",   (void*)hook_CloseServiceHandle,   (void**)&real_CloseServiceHandle},
        {"KERNEL32.dll", "LoadLibraryA",         (void*)hook_LoadLibraryA,         (void**)&real_LoadLibraryA},
        {"KERNEL32.dll", "LoadLibraryW",         (void*)hook_LoadLibraryW,         (void**)&real_LoadLibraryW},
        {"KERNEL32.dll", "LoadLibraryExW",       (void*)hook_LoadLibraryExW,       (void**)&real_LoadLibraryExW},
        {"KERNEL32.dll", "CreateMutexA",         (void*)hook_CreateMutexA,         (void**)&real_CreateMutexA},
    };
    g_hooked = hook_imports(up, "unityplayer", table, 8) == 8;
}

// UnityPlayer is occasionally not in the module list yet when DllMain runs.
DWORD WINAPI retry_hook(LPVOID) {
    for (int i = 0; i < 2000 && !g_hooked; ++i) {
        HMODULE up = GetModuleHandleW(L"UnityPlayer.dll");
        if (up) {
            hook_unity_player(up);
            break;
        }
        Sleep(1);
    }
    if (!g_hooked) logf("sptushonka: UnityPlayer.dll never appeared, nothing hooked");
    return 0;
}

// Unity writes no dump for these and the managed side logs nothing, so the faulting module,
// offset and a rough caller chain are written here. Reports only, never handles.
LONG WINAPI on_exception(PEXCEPTION_POINTERS info) {
    static LONG reported = 0;
    if (info->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;

    void*   at  = info->ExceptionRecord->ExceptionAddress;
    HMODULE mod = nullptr;
    char    name[MAX_PATH] = "<unknown>";
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)at, &mod) && mod) {
        GetModuleFileNameA(mod, name, sizeof name);
    }
    const char* leaf = strrchr(name, kSep);
    leaf = leaf ? leaf + 1 : name;
    // Managed null references surface as access violations raised through KERNELBASE and are handled.
    if (_stricmp(leaf, "KERNELBASE.dll") == 0) return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedIncrement(&reported) > 4) return EXCEPTION_CONTINUE_SEARCH;
    const bool      has_info = info->ExceptionRecord->NumberParameters >= 2;
    const ULONG_PTR op   = has_info ? info->ExceptionRecord->ExceptionInformation[0] : 0;
    const ULONG_PTR addr = has_info ? info->ExceptionRecord->ExceptionInformation[1] : 0;
    logf("FAULT: access violation %s 0x%llX at %s+0x%llX", op == 1 ? "writing" : "reading",
         (unsigned long long)addr, leaf, mod ? (unsigned long long)((uintptr_t)at - (uintptr_t)mod) : 0ull);
    logf("       rcx=0x%llX rdx=0x%llX r8=0x%llX r9=0x%llX",
         (unsigned long long)info->ContextRecord->Rcx, (unsigned long long)info->ContextRecord->Rdx,
         (unsigned long long)info->ContextRecord->R8, (unsigned long long)info->ContextRecord->R9);

    // Invoker stubs hold the MethodInfo in a register, and a minidump carries no heap to read it from later.
    const DWORD64 regs[] = {info->ContextRecord->Rbx, info->ContextRecord->Rdi, info->ContextRecord->R8,
                            info->ContextRecord->Rdx, info->ContextRecord->Rsi};
    for (DWORD64 reg : regs) {
        char method[128] = "", klass[128] = "";
        __try {
            const char* name = *(const char**)(reg + 0x18);
            const char* cls  = *(const char**)(*(uintptr_t*)(reg + 0x20) + 0x10);
            strncpy(method, name, sizeof method - 1);
            strncpy(klass, cls, sizeof klass - 1);
        } __except (EXCEPTION_EXECUTE_HANDLER) { continue; }
        bool printable = method[0] && klass[0];
        for (const char* c = method; printable && *c; ++c) printable = *c >= 0x20 && *c < 0x7f;
        if (printable) logf("       method? %s::%s (0x%llX)", klass, method, (unsigned long long)reg);
    }

    // Stack values that land in a module's code approximate the call chain well enough.
    uintptr_t* sp = (uintptr_t*)info->ContextRecord->Rsp;
    int shown = 0;
    for (int i = 0; i < 256 && shown < 8; ++i) {
        uintptr_t v = 0;
        __try { v = sp[i]; } __except (EXCEPTION_EXECUTE_HANDLER) { break; }
        if (v < 0x10000) continue;
        HMODULE m = nullptr;
        if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCSTR)v, &m) || !m) continue;
        char mp[MAX_PATH] = "";
        GetModuleFileNameA(m, mp, sizeof mp);
        const char* ml = strrchr(mp, kSep);
        ml = ml ? ml + 1 : mp;
        logf("       caller[%d] %s+0x%llX", shown, ml, (unsigned long long)(v - (uintptr_t)m));
        ++shown;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

bool host_is_game() {
    const char* leaf = strrchr(g_dir, kSep);
    return leaf && _stricmp(leaf + 1, "EscapeFromTarkov.exe") == 0;
}

// Every instance that started while another held the log left a tushonka.<pid>.log behind, and with
// Fika or a headless client that is one per launch. A delete fails on the ones still being written,
// so what survives is the set of instances actually running.
void prune_stale_logs() {
    WIN32_FIND_DATAA found = {};
    HANDLE           h = FindFirstFileA(path_in_dir("tushonka.*.log").c_str(), &found);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (_stricmp(found.cFileName, "tushonka.log") != 0) {
            DeleteFileA(path_in_dir(found.cFileName).c_str());
        }
    } while (FindNextFileA(h, &found));
    FindClose(h);
}

// The one client build this loader is for, 1.3.0.1.48558. A PE timestamp and image size name a build
// exactly and both move with every BSG patch. install.bat prints the pair it installed against. The
// version lives here rather than in a string so a refusal cannot name the build it wants.
constexpr uint32_t kClientTimeDateStamp = 0x6AE87AA9;
constexpr uint32_t kClientSizeOfImage   = 0x079C2000;

// GameAssembly is not mapped yet at attach, so the two fields are read off the file.
bool game_assembly_build(uint32_t& stamp, uint32_t& image) {
    FILE* f = fopen(path_in_dir("GameAssembly.dll").c_str(), "rb");
    if (!f) return false;
    uint8_t      head[0x400] = {};
    const size_t got = fread(head, 1, sizeof head, f);
    fclose(f);
    if (got < sizeof head || *(uint16_t*)head != IMAGE_DOS_SIGNATURE) return false;
    const uint32_t nt = pe::rd32(head, 0x3c);
    if (nt + 0x54 > sizeof head || pe::rd32(head, nt) != IMAGE_NT_SIGNATURE) return false;
    stamp = pe::rd32(head, nt + 8);
    image = pe::rd32(head, nt + 0x50);
    return true;
}

// BepInEx and the doorstop alone are any modded install, the plugin folder is ours.
bool spt_is_installed() {
    const DWORD attrs = GetFileAttributesA(path_in_dir("BepInEx\\plugins\\sptushonka").c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

// Refusing before anything is hooked keeps the BattlEye gate and the metadata rewrite out of every
// install this loader was not built for. The game then fails its own checks as it normally would.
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
        snprintf(text, sizeof text, "this client is %08X/%08X and is not the one SPT ships for", stamp, image);
        why = text;
        return false;
    }

    return true;
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE mod, DWORD reason, LPVOID) {
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    DisableThreadLibraryCalls(mod);
    resolve_forwards();

    // The crash handler beside the game picks this DLL up too and only needs the forwards.
    GetModuleFileNameA(nullptr, g_dir, sizeof g_dir);
    if (!host_is_game()) return TRUE;
    char* slash = strrchr(g_dir, kSep);
    if (slash) *slash = 0;

    InitializeCriticalSection(&g_log_cs);
    prune_stale_logs();
    // A running instance holds tushonka.log, so another one logs beside it under its process id.
    std::string log = path_in_dir("tushonka.log");
    if (!DeleteFileA(log.c_str()) && GetLastError() == ERROR_SHARING_VIOLATION) {
        log = path_in_dir(("tushonka." + std::to_string(GetCurrentProcessId()) + ".log").c_str());
    }
    g_log = fopen(log.c_str(), "a");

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
        hook_unity_player(up);
    } else {
        CreateThread(nullptr, 0, retry_hook, nullptr, 0, nullptr);
    }
    AddVectoredExceptionHandler(1, on_exception);
    return TRUE;
}
