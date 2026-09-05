#include "metacrypto.h"

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <unordered_map>

namespace meta {

namespace {

void say(void (*log)(const char*), const char* fmt, ...) {
    if (!log) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    log(buf);
}

inline uint32_t rd32(const std::vector<uint8_t>& b, size_t o) {
    uint32_t v; memcpy(&v, b.data() + o, 4); return v;
}
inline void wr32(std::vector<uint8_t>& b, size_t o, uint32_t v) {
    memcpy(b.data() + o, &v, 4);
}

// The shuffle constant the whole keystream derives from.
inline uint64_t shuffle_seed(uint32_t reduced) {
    return (KEY_ADD + KEY_MULT * (uint64_t)reduced) % KEY_FINAL;
}

// Scores a seed by replaying only the swaps that reach the tail window.
int score_candidate(const std::vector<uint8_t>& cipher, size_t n, size_t window, uint32_t reduced) {
    const uint64_t b  = shuffle_seed(reduced);
    const size_t   lo = n - window;
    std::unordered_map<size_t, size_t> moved;
    moved.reserve(window * 2);

    for (size_t i = n - 1;; --i) {
        const size_t j  = (size_t)(b % ((uint64_t)i + 1));
        auto         ii = moved.find(i);
        auto         jj = moved.find(j);
        const size_t vi = ii == moved.end() ? i : ii->second;
        const size_t vj = jj == moved.end() ? j : jj->second;
        moved[i] = vj;
        moved[j] = vi;
        if (i == lo) break;
    }

    int hits = 0;
    for (size_t k = 0; k < window; ++k) {
        auto         it  = moved.find(lo + k);
        const size_t src = it == moved.end() ? lo + k : it->second;
        const uint8_t ks = (uint8_t)((src % 254) + 1);
        if ((cipher[lo + k] ^ ks) == 0) ++hits;
    }
    return hits;
}

std::vector<uint8_t> build_keystream(uint32_t reduced, size_t n) {
    std::vector<uint8_t> ks(n);
    for (size_t i = 0; i < n; ++i) ks[i] = (uint8_t)((i % 254) + 1);
    const uint64_t b = shuffle_seed(reduced);
    for (size_t i = n - 1; i >= 1; --i) {
        const size_t j = (size_t)(b % ((uint64_t)i + 1));
        const uint8_t t = ks[i]; ks[i] = ks[j]; ks[j] = t;
    }
    return ks;
}

}  // namespace

bool decode(std::vector<uint8_t>& b, Decoded& out, void (*log)(const char*)) {
    const size_t n = b.size();
    if (n <= HEADER * 2) return false;

    for (size_t i = 0; i < HEADER; ++i) b[i] ^= b[i + HEADER];

    const uint32_t blob_size   = rd32(b, 0);
    const uint32_t blob_offset = rd32(b, 4);
    if ((size_t)blob_offset + blob_size > n || blob_size < 4) return false;

    for (uint32_t i = 0; i < blob_size / 4; ++i) {
        const size_t   pos = blob_offset + i * 4;
        const uint32_t v   = nibble(rd32(b, pos));
        wr32(b, pos, v);
        if (i == 0) out.rawkey = v;
    }

    size_t s = blob_offset + 4, e = s;
    while (e < n && b[e] != 0) ++e;
    out.version.assign((const char*)b.data() + s, e - s);

    // 0x68 is the bias seen when the header offset field is outside the plausible band.
    const uint32_t cand = 0x100u - rd32(b, 4);
    out.g_C = (cand >= 0x40 && cand <= 0xC0) ? cand : 0x68u;

    say(log, "stage1: rawkey=0x%08X version=%s g_C=0x%X", out.rawkey, out.version.c_str(), out.g_C);

    wr32(b, 0, V31_SANITY);
    wr32(b, 4, (uint32_t)V31_VERSION);

    // A plaintext body means only the header was packed on this build.
    const char* probe = "System.Object";
    bool plain = false;
    for (size_t i = HEADER; i + 13 < n; ++i)
        if (memcmp(b.data() + i, probe, 13) == 0) { plain = true; break; }

    if (plain) {
        say(log, "stage2: body already plaintext, no outer cipher");
        out.was_ciphered = false;
        return true;
    }

    const size_t window = 8192;
    int      best_score = -1;
    uint32_t best       = 0;
    for (uint32_t r = 0; r < KEY_MOD; ++r) {
        const int z = score_candidate(b, n, window, r);
        if (z > best_score) { best_score = z; best = r; }
    }
    out.reduced   = best;
    out.zero_hits = best_score;
    out.was_ciphered = true;
    say(log, "stage2: reduced=%u (%d/%zu tail zero hits)", best, best_score, window);

    const std::vector<uint8_t> ks = build_keystream(best, n);
    for (size_t i = HEADER; i < n; ++i) b[i] ^= ks[i];
    return true;
}

}  // namespace meta
