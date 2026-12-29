// Unpacking a 1.3.5 image. The proxy never does this, it loads the image metadec has already
// fixed, so none of this is built into the DLL.
#include <cstring>
#include <unordered_map>

#include "../../src/packed.h"

namespace packed {

namespace {

// Fixed 32 bit permutation applied to each dword of the key blob.
uint32_t nibble(uint32_t v) {
    const uint32_t t8 = 8u * (v & 0xF1111111u);
    const uint32_t hi = ((((v & 0x66666666u) | t8 | ((v >> 3) & 0x11111111u)) >> 2) & 0x33333333u);
    const uint32_t lo = 4u * ((v & 0x62222222u) | (t8 & 0xF3333333u) | ((v >> 3) & 0x11111111u));
    return hi | lo;
}

}


const char* const kSectionNames[kSectionCount] = {
    "stringLiterals", "stringLiteralData", "strings", "events", "properties", "methods",
    "parameterDefaultValues", "fieldDefaultValues", "fieldAndParameterDefaultValueData",
    "fieldMarshaledSizes", "parameters", "fields", "genericParameters",
    "genericParameterConstraints", "genericContainers", "nestedTypes", "interfaces",
    "vtableMethods", "interfaceOffsets", "typeDefinitions", "typeInlineArrays", "images",
    "assemblies", "fieldRefs", "referencedAssemblies", "attributeData", "attributeDataRanges",
    "unresolvedIndirectCallParameterTypes", "unresolvedIndirectCallParameterRanges",
    "windowsRuntimeTypeNames", "windowsRuntimeStrings", "exportedTypeDefinitions",
};

namespace {

uint32_t rd32(const std::vector<uint8_t>& b, size_t at) {
    uint32_t v;
    memcpy(&v, b.data() + at, 4);
    return v;
}

// Only the swaps that reach the tail window matter, so a candidate costs the window, not the image.
int tail_hits(const std::vector<uint8_t>& cipher, size_t n, size_t window, uint32_t reduced) {
    const uint32_t b  = transform(reduced);
    const size_t   lo = n - window;
    std::unordered_map<size_t, size_t> moved;
    moved.reserve(window * 2);

    for (size_t i = n - 1;; --i) {
        const size_t j = (size_t)(b % (uint32_t)(i + 1));
        const auto   ii = moved.find(i);
        const auto   jj = moved.find(j);
        const size_t vi = ii == moved.end() ? i : ii->second;
        const size_t vj = jj == moved.end() ? j : jj->second;
        moved[i] = vj;
        moved[j] = vi;
        if (i == lo) break;
    }

    int hits = 0;
    for (size_t k = 0; k < window; ++k) {
        const auto   it  = moved.find(lo + k);
        const size_t src = it == moved.end() ? lo + k : it->second;
        if ((cipher[lo + k] ^ (uint8_t)(src % 254 + 1)) == 0) ++hits;
    }
    return hits;
}

std::vector<uint8_t> keystream(uint32_t reduced, size_t n) {
    std::vector<uint8_t> ks(n);
    for (size_t i = 0; i < n; ++i) ks[i] = (uint8_t)(i % 254 + 1);

    const uint32_t b = transform(reduced);
    for (size_t i = n - 1; i >= 1; --i) {
        const size_t j = (size_t)(b % (uint32_t)(i + 1));
        const uint8_t t = ks[i];
        ks[i] = ks[j];
        ks[j] = t;
    }
    return ks;
}

}

bool decode(std::vector<uint8_t>& buf, Decoded& out) {
    const size_t n = buf.size();
    if (!is_packed(buf.data(), n)) return false;

    // Stage 1, the header against the span that follows it.
    for (int i = 0; i < kHeaderSpan; ++i) buf[i] ^= buf[i + kHeaderSpan];

    const uint32_t block = rd32(buf, 0), length = rd32(buf, 4);
    if (!plausible_block(block, length) || block + length > (uint32_t)kHeaderSpan) return false;

    // The key blob is one bit permutation per dword and holds the seed and the build string.
    std::vector<uint8_t> key(buf.begin() + block, buf.begin() + block + length);
    for (uint32_t i = 0; i < length; i += 4) {
        const uint32_t v = nibble(rd32(key, i));
        memcpy(key.data() + i, &v, 4);
    }
    out.seed = rd32(key, 0);
    const char* text = (const char*)key.data() + 4;
    out.version.assign(text, strnlen(text, length - 4));
    out.key = key;

    // The packer moves bytes out of the header and pads the tail with as many zeroes, so the zero run
    // is both the count and the oracle the stage 2 key is searched against.
    int at[kMaxAnswer];
    const uint32_t count = positions(out.seed, at, kMaxAnswer);
    if (count == 0 || count != kHeaderSize - block) return false;

    uint32_t reduced = 0;
    int best = -1;
    for (uint32_t r = 0; r < 2230u; ++r) {
        const int hits = tail_hits(buf, n, count, r);
        if (hits > best) {
            best = hits;
            reduced = r;
        }
    }
    if (best != (int)count) return false;
    out.reduced = reduced;

    const std::vector<uint8_t> ks = keystream(reduced, n);
    for (size_t i = kHeaderSpan; i < n; ++i) buf[i] ^= ks[i];

    buf.resize(n + count);
    for (uint32_t i = 0; i < count; ++i) {
        memmove(buf.data() + at[i] + 1, buf.data() + at[i], buf.size() - at[i] - 1);
        buf[at[i]] = kHeader[at[i]];
    }
    out.inserted = count;
    return true;
}

void sections(const std::vector<uint8_t>& buf, Section out[kSectionCount]) {
    for (int i = 0; i < kSectionCount; ++i) {
        const size_t at = kTableAt + (size_t)i * 12;
        out[i].offset = rd32(buf, at);
        out[i].size   = rd32(buf, at + 4);
        out[i].count  = rd32(buf, at + 8);
    }
}

}
