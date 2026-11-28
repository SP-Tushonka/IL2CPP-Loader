#define _CRT_SECURE_NO_WARNINGS
// Runs Arena's own metadata loader offline, with the /client/metadata response supplied instead of
// fetched, and writes the buffer it leaves behind. emit_v39.py turns that into a stock v39 file.
//
//   arena-finish <game dir> <packed global-metadata.dat> <metadata_response.json> <out>
//
// The response is the decoded JSON body {"err":0,...,"data":{"value":"<hex>"}}. The bare hex
// value alone yields an empty vector.
//
// RVAs are for Arena 0.6.0.0.47752 (Unity 6000.3.6f1) and move with every build.
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

constexpr uintptr_t kBufferGlobal = 0x8D4CBA8;  // the loader keeps the file buffer here
constexpr uintptr_t kStage1       = 0x670C80;   // header unmask, reads the buffer from the global
constexpr uintptr_t kTableFromStr = 0x674AE0;   // parses the server value into the section vector
constexpr uintptr_t kRelocate     = 0x671F60;
constexpr uintptr_t kFinish       = 0x677480;
constexpr uint32_t  kKey          = 0xD1D7C8D2;  // from the key blob, nibble permuted
constexpr uint32_t  kPick         = 13;          // the pick the live request was keyed with
constexpr size_t    kTableBytes   = 77;          // 40 + hash(key) % 40, checked by the loader

// MSVC std::string layout, which the loader's helpers take by reference.
struct MsvcString {
    union {
        char  buf[16];
        char* ptr;
    };
    uint64_t size;
    uint64_t cap;
};

uint8_t* g_base = nullptr;

uint64_t call(uintptr_t rva, uint64_t a = 0, uint64_t b = 0, uint64_t c = 0, uint64_t d = 0) {
    typedef uint64_t (*Fn)(uint64_t, uint64_t, uint64_t, uint64_t);
    return ((Fn)(g_base + rva))(a, b, c, d);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: arena-finish <game dir> <packed global-metadata.dat> <metadata_response.json> <out>\n");
        return 2;
    }
    SetDllDirectoryA(argv[1]);
    const std::string ga = std::string(argv[1]) + "\\GameAssembly.dll";
    HMODULE m = LoadLibraryExA(ga.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!m) {
        fprintf(stderr, "cannot load %s (%lu)\n", ga.c_str(), GetLastError());
        return 1;
    }
    g_base = (uint8_t*)m;

    FILE* f = fopen(argv[2], "rb");
    if (!f) return 1;
    fseek(f, 0, SEEK_END);
    const size_t n = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t* buf = (uint8_t*)VirtualAlloc(nullptr, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    fread(buf, 1, n, f);
    fclose(f);

    uint8_t** global = (uint8_t**)(g_base + kBufferGlobal);
    *global = buf;
    call(kStage1, (uint64_t)buf, n);

    // The body is long enough that the string is heap form. The loader only reads it.
    static char value[4096];
    f = fopen(argv[3], "rb");
    if (!f) return 1;
    fread(value, 1, sizeof value - 1, f);
    fclose(f);
    for (size_t i = strlen(value); i > 0 && (value[i - 1] == '\n' || value[i - 1] == '\r'); --i) value[i - 1] = 0;
    MsvcString s{};
    s.ptr = value;
    s.size = strlen(value);
    s.cap = s.size;

    alignas(16) uint64_t vec[3] = {};
    call(kTableFromStr, (uint64_t)vec, (uint64_t)&s, kPick);
    const size_t got = (size_t)(vec[1] - vec[0]);
    printf("section vector %zu bytes (want %zu)\n", got, kTableBytes);
    if (got != kTableBytes) return 1;

    call(kRelocate, (uint64_t)*global, n, (uint64_t)vec);
    call(kFinish, n, kKey, (uint64_t)vec);

    f = fopen(argv[4], "wb");
    fwrite(*global, 1, n, f);
    fclose(f);
    printf("wrote %s (%zu bytes)\n", argv[4], n);
    return 0;
}
