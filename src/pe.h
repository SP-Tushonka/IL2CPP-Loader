// Minimal PE reader shared by the offline tool and the in-process DLL.
// Works on both a file image (is_image=false) and a mapped module (is_image=true).
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace pe {

struct Section {
    char     name[9];
    uint32_t va, vsize, rawsize, rawptr;
};

struct Image {
    const uint8_t*       base = nullptr;
    size_t               size = 0;
    bool                 is_image = false;
    std::vector<Section> sections;
    uint32_t             export_dir_rva = 0, export_dir_size = 0;
};

inline uint16_t rd16(const uint8_t* b, size_t o) { uint16_t v; memcpy(&v, b + o, 2); return v; }
inline uint32_t rd32(const uint8_t* b, size_t o) { uint32_t v; memcpy(&v, b + o, 4); return v; }
inline uint64_t rd64(const uint8_t* b, size_t o) { uint64_t v; memcpy(&v, b + o, 8); return v; }

inline bool parse(Image& img, const uint8_t* base, size_t size, bool is_image) {
    if (size < 0x40) return false;
    img.base = base; img.size = size; img.is_image = is_image;

    const uint32_t e = rd32(base, 0x3c);
    if (e + 0x18 > size || rd32(base, e) != 0x00004550) return false;  // "PE\0\0"

    const uint16_t nsec    = rd16(base, e + 6);
    const uint16_t optsize = rd16(base, e + 20);
    const size_t   opt     = e + 24;
    const uint16_t magic   = rd16(base, opt);
    const size_t   ddir    = opt + (magic == 0x20b ? 0x70 : 0x60);
    if (ddir + 8 <= size) {
        img.export_dir_rva  = rd32(base, ddir + 0);
        img.export_dir_size = rd32(base, ddir + 4);
    }

    const size_t sbase = e + 24 + optsize;
    for (uint16_t i = 0; i < nsec && i < 96; ++i) {
        const size_t o = sbase + i * 40;
        if (o + 40 > size) break;
        Section s{};
        memcpy(s.name, base + o, 8);
        s.name[8] = 0;
        s.vsize   = rd32(base, o + 8);
        s.va      = rd32(base, o + 12);
        s.rawsize = rd32(base, o + 16);
        s.rawptr  = rd32(base, o + 20);
        img.sections.push_back(s);
    }
    return !img.sections.empty();
}

inline const Section* section(const Image& img, const char* needle) {
    for (const auto& s : img.sections)
        if (strstr(s.name, needle)) return &s;
    return nullptr;
}

// Byte range of a section within `base`, in whichever addressing `base` uses.
inline void range(const Image& img, const Section& s, size_t& lo, size_t& hi) {
    if (img.is_image) { lo = s.va;     hi = (size_t)s.va + s.vsize; }
    else              { lo = s.rawptr; hi = (size_t)s.rawptr + s.rawsize; }
}

// Byte offset within `base` -> RVA. Returns -1 when the offset is in no section.
inline int64_t to_rva(const Image& img, size_t off) {
    if (img.is_image) return (int64_t)off;
    for (const auto& s : img.sections)
        if (off >= s.rawptr && off < (size_t)s.rawptr + s.rawsize)
            return (int64_t)s.va + (int64_t)(off - s.rawptr);
    return -1;
}

inline int64_t to_off(const Image& img, uint32_t rva) {
    if (img.is_image) return (int64_t)rva;
    for (const auto& s : img.sections) {
        const uint32_t span = s.vsize > s.rawsize ? s.vsize : s.rawsize;
        if (rva >= s.va && rva < s.va + span)
            return (int64_t)s.rawptr + (int64_t)(rva - s.va);
    }
    return -1;
}

inline int64_t export_rva(const Image& img, const char* want) {
    if (!img.export_dir_rva) return -1;
    const int64_t eo = to_off(img, img.export_dir_rva);
    if (eo < 0) return -1;
    const uint8_t* b = img.base;
    const uint32_t nnames  = rd32(b, eo + 0x18);
    const uint32_t a_funcs = rd32(b, eo + 0x1c);
    const uint32_t a_names = rd32(b, eo + 0x20);
    const uint32_t a_ords  = rd32(b, eo + 0x24);
    const int64_t  no = to_off(img, a_names), fo = to_off(img, a_funcs), oo = to_off(img, a_ords);
    if (no < 0 || fo < 0 || oo < 0) return -1;
    for (uint32_t i = 0; i < nnames; ++i) {
        const int64_t so = to_off(img, rd32(b, no + i * 4));
        if (so < 0) continue;
        if (strcmp((const char*)b + so, want) == 0)
            return (int64_t)rd32(b, fo + (size_t)rd16(b, oo + i * 2) * 4);
    }
    return -1;
}

}  // namespace pe
