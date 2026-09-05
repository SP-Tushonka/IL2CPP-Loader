#include "gareg.h"

#include <cstring>
#include <unordered_map>

namespace gareg {
namespace {

inline uint32_t rd32(const uint8_t* b, int64_t o) { uint32_t v; memcpy(&v, b + o, 4); return v; }
inline uint64_t rd64(const uint8_t* b, int64_t o) { uint64_t v; memcpy(&v, b + o, 8); return v; }

int64_t va_to_off(const pe::Image& img, uint64_t va) {
    if (va < (uint64_t)kImageBase) return -1;
    const uint64_t rva = va - kImageBase;
    if (rva > 0xFFFFFFFFull) return -1;
    return pe::to_off(img, (uint32_t)rva);
}

int64_t off_to_va(const pe::Image& img, int64_t off) {
    const int64_t rva = pe::to_rva(img, (size_t)off);
    return rva < 0 ? -1 : kImageBase + rva;
}

// An Il2CppType's third dword packs the type enum in bits 16..23. Anything outside
// 1..0x21 is not a type, which makes "is this a types[] entry" cheap and strict.
bool looks_like_type(const pe::Image& img, uint64_t va) {
    const int64_t o = va_to_off(img, va);
    if (o < 0 || (size_t)o + 12 > img.size) return false;
    const uint32_t kind = (rd32(img.base, o + 8) >> 16) & 0xff;
    return kind >= 1 && kind <= 0x21;
}

// Longest run of consecutive qwords that all point at plausible Il2CppTypes.
// That run is Il2CppMetadataRegistration::types.
bool longest_type_run(const pe::Image& img, int64_t& best_off, int64_t& best_len) {
    best_off = 0;
    best_len = 0;
    for (const auto& s : img.sections) {
        if (!strstr(s.name, "data")) continue;
        const int64_t end = (int64_t)s.rawptr + s.rawsize;
        int64_t p = s.rawptr;
        while (p + 8 <= end) {
            int64_t run = 0, q = p;
            while (q + 8 <= end && looks_like_type(img, rd64(img.base, q))) {
                ++run;
                q += 8;
            }
            if (run > best_len) { best_len = run; best_off = p; }
            p = run ? q + 8 : p + 8;
        }
    }
    return best_len >= 1000;
}

}  // namespace

Anchors find(const pe::Image& img) {
    Anchors a;

    int64_t types_off = 0, run = 0;
    if (!longest_type_run(img, types_off, run)) return a;
    a.types_count = run;

    const int64_t types_va = off_to_va(img, types_off);
    if (types_va < 0) return a;

    // The registration holds types at +0x38 and typesCount at +0x30. The count must match the run.
    int64_t reg_off = -1;
    const uint64_t needle = (uint64_t)types_va;
    for (const auto& s : img.sections) {
        if (!strstr(s.name, "data")) continue;
        const int64_t end = (int64_t)s.rawptr + s.rawsize;
        for (int64_t p = s.rawptr; p + 8 <= end; p += 8) {
            if (rd64(img.base, p) != needle) continue;
            if (p < 0x38) continue;
            const int64_t cand = p - 0x38;
            const uint64_t count = rd64(img.base, cand + 0x30);
            if ((int64_t)count >= run - 5 && (int64_t)count <= run + 5) {
                reg_off = cand;
                a.types_count = (int64_t)count;
                break;
            }
        }
        if (reg_off >= 0) break;
    }
    if (reg_off < 0) return a;
    a.registration_va = (uint64_t)off_to_va(img, reg_off);

    // Walk types[]; CLASS (0x12) and VALUETYPE (0x11) carry a typeDefinitionIndex in
    // their first dword. The largest one bounds the typeDefinitions section.
    int64_t highest = -1;
    for (int64_t i = 0; i < a.types_count; ++i) {
        const int64_t o = va_to_off(img, rd64(img.base, types_off + i * 8));
        if (o < 0 || (size_t)o + 12 > img.size) continue;
        const uint32_t kind = (rd32(img.base, o + 8) >> 16) & 0xff;
        if (kind != 0x11 && kind != 0x12) continue;
        const int64_t idx = (int32_t)rd32(img.base, o);
        if (idx > highest) highest = idx;
    }
    if (highest < 0) return a;
    a.typedef_count = highest + 1;

    a.ok = true;
    return a;
}

}  // namespace gareg
