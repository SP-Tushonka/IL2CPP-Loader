// Emits a standard il2cpp v31 image from a decoded body. Sections are relocated behind a fresh
// header, which is safe because no section stores an absolute file offset, and the permuted
// Il2CppTypeDefinition fields are rewritten into canonical order.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace v31 {

constexpr int kSectionCount = 31;
constexpr int kHeaderSize   = 8 + kSectionCount * 8;  // 0x108
constexpr int kTypeDefSize  = 0x58;
constexpr int kTypeDefFields = 26;

extern const char* const kSectionNames[kSectionCount];

struct Section {
    uint32_t offset = 0;  // into the decoded body
    uint32_t size   = 0;
};

struct Layout {
    Section  section[kSectionCount];
    uint32_t typedef_slot_offset = 0;  // where typeDefinitions lives in the decoded body
    uint32_t typedef_count = 0;
    bool     ok = false;
};

// Il2CppTypeDefinition field offsets, canonical and as permuted by rawkey. 16 x u32, 8 x u16, 2 x u32.
void field_offsets(uint32_t rawkey, int32_t out_permuted[kTypeDefFields]);
void field_offsets_canonical(int32_t out[kTypeDefFields]);

// Build the output image. `body` is the stage-1/2 decoded buffer.
bool emit(const std::vector<uint8_t>& body, const Layout& layout, uint32_t rawkey,
          std::vector<uint8_t>& out, std::string& err);

}  // namespace v31
