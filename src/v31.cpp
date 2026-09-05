#include "v31.h"

#include <cstring>

namespace v31 {

const char* const kSectionNames[kSectionCount] = {
    "stringLiteral", "stringLiteralData", "string", "events", "properties", "methods",
    "parameterDefaultValues", "fieldDefaultValues", "fieldAndParameterDefaultValueData",
    "fieldMarshaledSizes", "parameters", "fields", "genericParameters",
    "genericParameterConstraints", "genericContainers", "nestedTypes", "interfaces",
    "vtableMethods", "interfaceOffsets", "typeDefinitions", "images", "assemblies",
    "fieldRefs", "referencedAssemblies", "attributeData", "attributeDataRange",
    "unresolvedIndirectCallParameterTypes", "unresolvedIndirectCallParameterRanges",
    "windowsRuntimeTypeNames", "windowsRuntimeStrings", "exportedTypeDefinitions",
};

namespace {

constexpr uint32_t kKeyMod = 0x8BA;
constexpr uint64_t kMult   = 0x1657A1;
constexpr uint64_t kAdd    = 0x3CF8479F;
constexpr uint64_t kFinal  = 0xC4653218;

// 16 x u32, then 8 x u16, then 2 x u32.
int field_width(int i) { return (i >= 16 && i < 24) ? 2 : 4; }

inline void wr32(std::vector<uint8_t>& b, size_t o, uint32_t v) { memcpy(b.data() + o, &v, 4); }

}  // namespace

void field_offsets_canonical(int32_t out[kTypeDefFields]) {
    int32_t run = 0;
    for (int i = 0; i < kTypeDefFields; ++i) {
        out[i] = run;
        run += field_width(i);
    }
}

// The packer shuffles the field order with one constant derived from rawkey.
void field_offsets(uint32_t rawkey, int32_t out[kTypeDefFields]) {
    const uint64_t base = (kAdd + kMult * (uint64_t)(rawkey % kKeyMod)) % kFinal;
    int order[kTypeDefFields];
    for (int i = 0; i < kTypeDefFields; ++i) order[i] = i;
    for (int i = 0; i < kTypeDefFields; ++i) {
        const int from = kTypeDefFields - 1 - i;
        const int to   = (int)(base % (uint64_t)(from + 1));
        const int t = order[from];
        order[from] = order[to];
        order[to] = t;
    }
    int32_t run = 0;
    for (int i = 0; i < kTypeDefFields; ++i) {
        const int f = order[i];
        out[f] = run;
        run += field_width(f);
    }
}

bool emit(const std::vector<uint8_t>& body, const Layout& layout, uint32_t rawkey,
          std::vector<uint8_t>& out, std::string& err) {
    if (!layout.ok) { err = "layout not resolved"; return false; }

    // il2cpp walks some tables by counts from GameAssembly, not from this header, so an empty
    // section still needs a real zero filled destination rather than offset 0.
    constexpr uint32_t kZeroPad = 4u << 20;

    // Lay the output out: header, then each non-empty section 16-byte aligned.
    uint32_t cursor = (kHeaderSize + 15) & ~15u;
    const uint32_t zero_block = cursor;
    cursor += kZeroPad;

    uint32_t new_offset[kSectionCount] = {};
    for (int i = 0; i < kSectionCount; ++i) {
        if (layout.section[i].size == 0) { new_offset[i] = zero_block; continue; }
        const uint64_t end = (uint64_t)layout.section[i].offset + layout.section[i].size;
        if (end > body.size()) {
            err = std::string("section ") + kSectionNames[i] + " runs past the decoded body";
            return false;
        }
        new_offset[i] = cursor;
        cursor += (layout.section[i].size + 15) & ~15u;
    }

    out.assign(cursor, 0);
    wr32(out, 0, 0xFAB11BAF);
    wr32(out, 4, 31);
    for (int i = 0; i < kSectionCount; ++i) {
        wr32(out, 8 + (size_t)i * 8 + 0, new_offset[i]);
        wr32(out, 8 + (size_t)i * 8 + 4, layout.section[i].size);
    }
    for (int i = 0; i < kSectionCount; ++i) {
        if (!layout.section[i].size) continue;
        memcpy(out.data() + new_offset[i], body.data() + layout.section[i].offset,
               layout.section[i].size);
    }

    // The packer drops exportedTypeDefinitions but ships image records that index it. Mark
    // every image as having none so no consumer walks an empty table.
    constexpr int      images = 20;
    constexpr uint32_t kImageRecord = 40;
    if (layout.section[images].size % kImageRecord != 0) { err = "images section is not 40 byte records"; return false; }
    for (uint32_t r = 0; r < layout.section[images].size / kImageRecord; ++r) {
        const size_t rec = new_offset[images] + (size_t)r * kImageRecord;
        wr32(out, rec + 16, 0xFFFFFFFFu);
        wr32(out, rec + 20, 0u);
    }

    // typeDefinitions into canonical field order.
    const int td = 19;
    if (layout.section[td].size) {
        int32_t perm[kTypeDefFields], canon[kTypeDefFields];
        field_offsets(rawkey, perm);
        field_offsets_canonical(canon);

        const uint32_t count = layout.section[td].size / kTypeDefSize;
        uint8_t rec[kTypeDefSize];
        for (uint32_t r = 0; r < count; ++r) {
            uint8_t* dst = out.data() + new_offset[td] + (size_t)r * kTypeDefSize;
            memcpy(rec, dst, kTypeDefSize);
            for (int f = 0; f < kTypeDefFields; ++f)
                memcpy(dst + canon[f], rec + perm[f], (size_t)field_width(f));
        }
    }
    return true;
}

}  // namespace v31
