// Unpacking a 1.3.5 image. The proxy never does this, it loads the image metadec has already
// fixed, so none of this is built into the DLL.
#include <cstring>
#include <unordered_map>
#include <vector>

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

// ---- solving the bytes the packer lifted -----------------------------------------------------
// The packer removes bytes from the section table and the client asks the backend for them. They
// are all recoverable from the file, so no build carries them in source.
//
// What pins the answer. The section order is one Fisher-Yates shuffle over transform(seed), the
// same construction v107.cpp uses for the Il2CppTypeDefinition field order. Sections tile from
// byte 416, each starting at the previous end rounded up to 4, and the chain ends exactly at the
// packed length. A boundary may carry four bytes of padding. v107's record sizes tie a shaped
// section's size to its count, and the sections holding bytes or strings are checked against the
// data they hold.

constexpr int    kSlack        = 4;
constexpr size_t kMaxOptions   = 400000;

// A range so wide the enumeration runs away means the solve cannot be trusted, so it is reported
// rather than quietly answered from a truncated list.
bool g_too_many = false;
constexpr int    kFirstSection = 416;

struct Partial {
    uint8_t value[kHeaderSize] = {};
    bool    known[kHeaderSize] = {};
};

int cell(int sec, int k) {
    return kTableAt + sec * 12 + k * 4;
}

uint32_t align4(uint32_t x) {
    return (x + 3u) & ~3u;
}

bool whole(const Partial& h, int at, uint32_t& value) {
    for (int i = 0; i < 4; ++i) {
        if (!h.known[at + i]) return false;
    }
    memcpy(&value, h.value + at, 4);
    return true;
}

bool fit(Partial& h, int at, uint32_t value) {
    uint8_t bytes[4];
    memcpy(bytes, &value, 4);
    for (int i = 0; i < 4; ++i) {
        if (h.known[at + i]) {
            if (h.value[at + i] != bytes[i]) return false;
        } else {
            h.value[at + i] = bytes[i];
            h.known[at + i] = true;
        }
    }
    return true;
}

void collect(const Partial& h, int at, uint32_t lo, uint32_t hi, uint32_t step, int i, uint32_t acc,
             std::vector<uint32_t>& out) {
    if (out.size() > kMaxOptions) {
        g_too_many = true;
        return;
    }
    if (i < 0) {
        if (acc >= lo && acc <= hi && (step == 0 || acc % step == 0)) out.push_back(acc);
        return;
    }
    const uint32_t shift = 8u * (uint32_t)i;
    const uint64_t span  = (1ull << shift) - 1ull;
    const int from = h.known[at + i] ? h.value[at + i] : 0;
    const int to   = h.known[at + i] ? h.value[at + i] : 255;
    for (int b = from; b <= to; ++b) {
        const uint64_t v = (uint64_t)acc | ((uint64_t)b << shift);
        if (v + span < lo || v > hi) continue;
        collect(h, at, lo, hi, step, i - 1, (uint32_t)v, out);
    }
}

// Values in [lo, hi] agreeing with the bytes already known. Built one byte at a time, so a range
// narrower than the unknown bytes allow costs nothing to apply.
std::vector<uint32_t> options(const Partial& h, int at, uint32_t lo, uint32_t hi, uint32_t step = 0) {
    std::vector<uint32_t> out;
    if (lo <= hi) collect(h, at, lo, hi, step, 3, 0, out);
    return out;
}

uint32_t index_size(uint32_t count) {
    return count > 0xFFFFu ? 4u : (count > 0xFFu ? 2u : 1u);
}

enum Width {
    wMethod, wParam, wField, wGparam, wGcontainer, wTypedef, wValueData, wEvent, wProperty,
    wNested, wIface, wWidthCount
};

constexpr int kWidthSection[wWidthCount] = {5, 10, 11, 12, 14, 19, 8, 3, 4, 15, 18};

// Record sizes v107 fixes. Zero means the section holds bytes or strings, or an index width it
// needs is still unknown.
void shapes(uint32_t ti, const int* w, uint32_t* rec) {
    for (int i = 0; i < kSectionCount; ++i) rec[i] = 0;
    rec[0] = 4;
    rec[8] = 1;
    rec[10] = 8 + ti;
    rec[11] = 8 + ti;
    rec[13] = ti;
    rec[15] = 4;
    rec[16] = ti;
    rec[17] = 4;
    rec[18] = ti + 4;
    rec[20] = ti + 4;
    rec[22] = 68;
    rec[24] = 4;
    rec[26] = 8;
    rec[27] = ti;
    rec[28] = 8;
    rec[31] = 4;
    if (w[wMethod] >= 0) {
        rec[3] = 8 + ti + 3u * w[wMethod];
        rec[4] = 12 + 2u * w[wMethod];
    }
    if (w[wTypedef] >= 0 && w[wParam] >= 0 && w[wGcontainer] >= 0)
        rec[5] = 20 + w[wTypedef] + ti + w[wParam] + w[wGcontainer];
    if (w[wParam] >= 0 && w[wValueData] >= 0) rec[6] = w[wParam] + ti + w[wValueData];
    if (w[wField] >= 0 && w[wValueData] >= 0) rec[7] = w[wField] + ti + w[wValueData];
    if (w[wGcontainer] >= 0) rec[12] = w[wGcontainer] + 12;
    if (w[wGparam] >= 0) rec[14] = 7 + w[wGparam];
    if (w[wField] >= 0) rec[23] = ti + w[wField];
    if (w[wGcontainer] >= 0 && w[wField] >= 0 && w[wMethod] >= 0 && w[wEvent] >= 0 &&
        w[wProperty] >= 0 && w[wNested] >= 0 && w[wIface] >= 0)
        rec[19] = 40 + 3u * ti + w[wGcontainer] + w[wField] + w[wMethod] + w[wEvent] + w[wProperty] +
                  w[wNested] + 2u * w[wIface];
    if (w[wTypedef] >= 0 && w[wMethod] >= 0) rec[21] = 28 + 2u * w[wTypedef] + w[wMethod];
}

// Every count, for one type index width and one set of sizes. The body is the decoded image before
// the lifted bytes go back, so an original offset sits `shift` bytes earlier in it.
bool derive_counts(const Partial& h, uint32_t ti, const uint32_t* size, const uint32_t* offset,
                   const std::vector<uint8_t>& body, uint32_t shift, uint32_t* out) {
    bool have[kSectionCount] = {};
    for (int s = 0; s < kSectionCount; ++s) {
        if (whole(h, cell(s, 2), out[s])) have[s] = true;
        if (size[s] == 0) {
            out[s] = 0;
            have[s] = true;
        }
    }
    if (size[18] == 0 || size[18] % (ti + 4)) return false;
    out[18] = size[18] / (ti + 4);
    have[18] = true;
    if (size[0]) {
        if (size[0] % 4) return false;
        out[0] = size[0] / 4;
        have[0] = true;
        // The literal offset array carries one entry per literal, and the data holds one fewer.
        out[1] = out[0] - 1;
        have[1] = true;
    }
    if (size[26]) {
        if (size[26] % 8) return false;
        const size_t last = (size_t)offset[26] - shift + size[26] - 8;
        if (last + 8 > body.size()) return false;
        memcpy(&out[25], body.data() + last + 4, 4);
        have[25] = true;
        // The sentinel range holds attributeData's real length, and the section is it padded to 4.
        if (size[25] != align4(out[25])) return false;
        out[26] = size[26] / 8;
        have[26] = true;
    }

    // Record sizes and surviving bytes feed each other, so both run until neither adds anything. A
    // count no record pins has one value its own bytes allow once it is held under its size.
    for (int round = 0; round < 12; ++round) {
        bool moved = false;
        int w[wWidthCount];
        for (int k = 0; k < wWidthCount; ++k)
            w[k] = have[kWidthSection[k]] ? (int)index_size(out[kWidthSection[k]]) : -1;
        uint32_t rec[kSectionCount];
        shapes(ti, w, rec);
        for (int s = 0; s < kSectionCount; ++s) {
            if (have[s] || !rec[s] || size[s] % rec[s]) continue;
            out[s] = size[s] / rec[s];
            have[s] = true;
            moved = true;
        }
        for (int s = 0; s < kSectionCount; ++s) {
            if (have[s]) continue;
            const std::vector<uint32_t> got = options(h, cell(s, 2), 0, size[s]);
            if (got.size() != 1) continue;
            out[s] = got[0];
            have[s] = true;
            moved = true;
        }
        if (!moved) break;
    }
    for (int s = 0; s < kSectionCount; ++s) {
        if (!have[s]) return false;
    }

    int w[wWidthCount];
    for (int k = 0; k < wWidthCount; ++k) w[k] = (int)index_size(out[kWidthSection[k]]);
    uint32_t rec[kSectionCount];
    shapes(ti, w, rec);
    for (int s = 0; s < kSectionCount; ++s) {
        if (!rec[s]) continue;
        if (out[s] == 0) {
            if (size[s]) return false;
        } else if (size[s] % out[s] || size[s] / out[s] != rec[s]) {
            return false;
        }
    }
    for (int s = 0; s < kSectionCount; ++s) {
        if (options(h, cell(s, 2), out[s], out[s]).empty()) return false;
    }
    return true;
}

// What the data itself says a section must look like.
bool plausible(int sec, uint32_t offset, uint32_t size, const std::vector<uint8_t>& body,
               uint32_t shift) {
    if (size == 0) return true;
    if (offset < (uint32_t)kHeaderSize || (size_t)offset - shift + size > body.size()) return false;
    const uint8_t* at = body.data() + offset - shift;
    if (sec == 0) {
        if (size % 4) return false;
        uint32_t previous = 0, value = 0;
        memcpy(&value, at, 4);
        if (value != 0) return false;
        for (uint32_t i = 0; i < size; i += 4) {
            memcpy(&value, at + i, 4);
            if (value < previous) return false;
            previous = value;
        }
        return true;
    }
    if (sec == 2) return at[0] >= 0x20 && at[0] < 0x7F && at[size - 1] == 0;
    if (sec == 26) return size % 8 == 0;
    return true;
}

struct Search {
    Partial              h;
    int                  order[kSectionCount] = {};
    const std::vector<uint8_t>* body = nullptr;
    uint32_t             shift = 0;
    uint32_t             end = 0;
    uint32_t             ti = 0;
    uint32_t             rec[kSectionCount] = {};
    uint32_t             offset[kSectionCount] = {};
    uint32_t             size[kSectionCount] = {};
    uint32_t             answer_offset[kSectionCount] = {};
    uint32_t             answer_size[kSectionCount] = {};
    uint32_t             answer_count[kSectionCount] = {};
    uint32_t             answer_ti = 0;
    int                  found = 0;
};

// The nearest offset ahead that the file already pins, which caps every size until then.
uint32_t ceiling(const Search& s, int slot) {
    for (int j = slot + 1; j < kSectionCount; ++j) {
        uint32_t known = 0;
        if (whole(s.h, cell(s.order[j], 0), known)) return known;
    }
    return s.end;
}

void walk(Search& s, int slot, uint32_t cursor) {
    if (s.found > 1) return;
    if (slot == kSectionCount) {
        if (cursor != s.end) return;
        uint32_t count[kSectionCount];
        if (!derive_counts(s.h, s.ti, s.size, s.offset, *s.body, s.shift, count)) return;
        if (++s.found == 1) {
            memcpy(s.answer_offset, s.offset, sizeof s.offset);
            memcpy(s.answer_size, s.size, sizeof s.size);
            memcpy(s.answer_count, count, sizeof count);
            s.answer_ti = s.ti;
        }
        return;
    }

    const int sec = s.order[slot];
    const uint32_t base = slot == 0 ? (uint32_t)kFirstSection : align4(cursor);
    for (int gap = 0; gap <= (slot == 0 ? 0 : kSlack); gap += kSlack) {
        const uint32_t offset = base + (uint32_t)gap;
        if (options(s.h, cell(sec, 0), offset, offset).empty()) continue;

        uint32_t lo = 0, hi = 0, next = 0;
        if (slot + 1 < kSectionCount && whole(s.h, cell(s.order[slot + 1], 0), next)) {
            lo = next > offset + 3 + kSlack ? next - offset - 3 - kSlack : 0;
            hi = next > offset ? next - offset : 0;
        } else if (slot + 1 == kSectionCount) {
            lo = s.end > offset + 3 + kSlack ? s.end - offset - 3 - kSlack : 0;
            hi = s.end > offset ? s.end - offset : 0;
        } else {
            const uint32_t top = ceiling(s, slot);
            hi = top > offset ? top - offset : 0;
        }

        for (const uint32_t size : options(s.h, cell(sec, 1), lo, hi, s.rec[sec])) {
            if (s.rec[sec] && options(s.h, cell(sec, 2), size / s.rec[sec], size / s.rec[sec]).empty())
                continue;
            if (!plausible(sec, offset, size, *s.body, s.shift)) continue;
            s.offset[sec] = offset;
            s.size[sec] = size;
            walk(s, slot + 1, offset + size);
            if (s.found > 1) return;
        }
    }
}

// Narrows what the file already shows before the search runs, which keeps the search small.
void propagate(Partial& h, const int* order, uint32_t end) {
    for (int round = 0; round < 40; ++round) {
        bool moved = false;
        uint32_t io_size = 0, io_count = 0, rec[kSectionCount] = {};
        if (whole(h, cell(18, 1), io_size) && whole(h, cell(18, 2), io_count) && io_count &&
            io_size % io_count == 0) {
            const uint32_t record = io_size / io_count;
            if (record == 5 || record == 6 || record == 8) {
                int w[wWidthCount];
                for (int k = 0; k < wWidthCount; ++k) {
                    uint32_t count = 0;
                    w[k] = whole(h, cell(kWidthSection[k], 2), count) ? (int)index_size(count) : -1;
                }
                shapes(record - 4, w, rec);
            }
        }
        const auto settle = [&](int at, uint32_t lo, uint32_t hi, uint32_t step) {
            const std::vector<uint32_t> got = options(h, at, lo, hi, step);
            if (got.size() != 1) return;
            uint32_t already = 0;
            if (whole(h, at, already)) return;
            if (fit(h, at, got[0])) moved = true;
        };
        for (int s = 0; s < kSectionCount; ++s) {
            uint32_t size = 0, count = 0;
            const bool has_size = whole(h, cell(s, 1), size);
            const bool has_count = whole(h, cell(s, 2), count);
            if (!rec[s]) continue;
            if (has_size && !has_count && size % rec[s] == 0) settle(cell(s, 2), size / rec[s], size / rec[s], 0);
            else if (has_count && !has_size) settle(cell(s, 1), count * rec[s], count * rec[s], 0);
        }
        for (int slot = 0; slot < kSectionCount; ++slot) {
            const int sec = order[slot];
            if (slot == 0) settle(cell(sec, 0), kFirstSection, kFirstSection, 0);
            uint32_t offset = 0, size = 0;
            if (!whole(h, cell(sec, 0), offset)) continue;
            if (whole(h, cell(sec, 1), size)) {
                if (slot + 1 < kSectionCount) {
                    const uint32_t lb = align4(offset + size);
                    settle(cell(order[slot + 1], 0), lb, lb + kSlack, 4);
                }
                continue;
            }
            uint32_t top = end;
            if (slot + 1 < kSectionCount && !whole(h, cell(order[slot + 1], 0), top)) continue;
            const uint32_t lo = top > offset + 3 + kSlack ? top - offset - 3 - kSlack : 0;
            settle(cell(sec, 1), lo, top > offset ? top - offset : 0, rec[sec]);
        }
        if (!moved) break;
    }
}

// Recovers the whole section table from the file. The type index width is not assumed, so all
// three are tried and the table is only accepted when exactly one layout survives.
bool solve_header(const std::vector<uint8_t>& body, const int* at, uint32_t count, uint32_t seed,
                  uint8_t* header) {
    Search s;
    s.body = &body;
    s.shift = count;
    s.end = (uint32_t)body.size();
    g_too_many = false;

    size_t taken = 0;
    for (int p = 0; p < kHeaderSize; ++p) {
        bool lifted = false;
        for (uint32_t i = 0; i < count; ++i) {
            if (at[i] == p) lifted = true;
        }
        if (lifted) continue;
        s.h.value[p] = body[taken++];
        s.h.known[p] = true;
    }
    // Byte 8 is the version field and the first two dwords are the packer's own, which the loader
    // zeroes. They sit outside the table, so nothing below reads them.
    s.h.value[8] = 1;
    s.h.known[8] = true;
    for (int p = 0; p < 8; ++p) {
        s.h.value[p] = 0;
        s.h.known[p] = true;
    }

    int order[kSectionCount];
    for (int i = 0; i < kSectionCount; ++i) order[i] = i;
    const uint32_t base = transform(seed);
    for (int i = 0; i < kSectionCount; ++i) {
        const int from = kSectionCount - 1 - i;
        const int to = (int)(base % (uint32_t)(from + 1));
        const int swap = order[from];
        order[from] = order[to];
        order[to] = swap;
    }
    memcpy(s.order, order, sizeof order);
    propagate(s.h, s.order, s.end);

    const Partial narrowed = s.h;
    for (const uint32_t ti : {1u, 2u, 4u}) {
        s.h = narrowed;
        s.ti = ti;
        int w[wWidthCount];
        for (int k = 0; k < wWidthCount; ++k) {
            uint32_t value = 0;
            w[k] = whole(s.h, cell(kWidthSection[k], 2), value) ? (int)index_size(value) : -1;
        }
        shapes(ti, w, s.rec);
        walk(s, 0, kFirstSection);
        if (s.found > 1) return false;
    }
    if (s.found != 1 || g_too_many) return false;

    s.h = narrowed;
    for (int sec = 0; sec < kSectionCount; ++sec) {
        if (!fit(s.h, cell(sec, 0), s.answer_offset[sec])) return false;
        if (!fit(s.h, cell(sec, 1), s.answer_size[sec])) return false;
        if (!fit(s.h, cell(sec, 2), s.answer_count[sec])) return false;
    }
    for (int p = 0; p < kHeaderSize; ++p) {
        if (!s.h.known[p]) return false;
    }
    memcpy(header, s.h.value, kHeaderSize);
    return true;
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

    uint8_t header[kHeaderSize];
    if (!solve_header(buf, at, count, out.seed, header)) return false;

    buf.resize(n + count);
    for (uint32_t i = 0; i < count; ++i) {
        memmove(buf.data() + at[i] + 1, buf.data() + at[i], buf.size() - at[i] - 1);
        buf[at[i]] = header[at[i]];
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
