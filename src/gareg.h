// Anchors read out of GameAssembly.dll. Il2CppMetadataRegistration::types names every CLASS and
// VALUETYPE type definition, and the largest index bounds the typeDefinitions section.
#pragma once
#include <cstdint>

#include "pe.h"

namespace gareg {

constexpr int64_t kImageBase = 0x180000000;

struct Anchors {
    bool     ok = false;
    uint64_t registration_va = 0;
    int64_t  types_count = 0;    // Il2CppMetadataRegistration::typesCount
    int64_t  typedef_count = 0;  // highest klassIndex + 1
};

// `img` must be a parsed GameAssembly.dll file image (is_image = false).
Anchors find(const pe::Image& img);

}  // namespace gareg
