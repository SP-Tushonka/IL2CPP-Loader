// Stages 1 and 2 of BSG's metadata packing, undone. Stage 1 XORs the header against the 0x200
// bytes after it and reveals the key blob. Stage 2 XORs the body with a shuffled keystream
// whose seed survives modulo 0x8BA, so all 2234 candidates are scored against the zero tail.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace meta {

constexpr size_t   HEADER    = 0x200;
constexpr uint32_t KEY_MOD   = 0x8BA;
constexpr uint64_t KEY_MULT  = 0x1657A1;
constexpr uint64_t KEY_ADD   = 0x3CF8479F;
constexpr uint64_t KEY_FINAL = 0xC4653218;
constexpr uint32_t V31_SANITY  = 0xFAB11BAF;
constexpr int32_t  V31_VERSION = 31;

struct Decoded {
    uint32_t    rawkey  = 0;   // stage 1 key, also seeds the typedef field permutation
    uint32_t    g_C     = 0;   // section pair offset bias
    uint32_t    reduced = 0;   // stage 2 shuffle seed
    int         zero_hits = 0; // score of `reduced` out of the window
    std::string version;       // e.g. "1.1.0.1.46911"
    bool        was_ciphered = false;
};

// Fixed 32-bit bit permutation applied to each dword of the key blob.
inline uint32_t nibble(uint32_t v) {
    const uint32_t t8 = 8u * (v & 0xF1111111u);
    const uint32_t hi = ((((v & 0x66666666u) | t8 | ((v >> 3) & 0x11111111u)) >> 2) & 0x33333333u);
    const uint32_t lo = 4u * ((v & 0x62222222u) | (t8 & 0xF3333333u) | ((v >> 3) & 0x11111111u));
    return hi | lo;
}

// Decode `buf` in place. Returns false only if the buffer is too small to be metadata.
bool decode(std::vector<uint8_t>& buf, Decoded& out,
            void (*log)(const char*) = nullptr);

}  // namespace meta
