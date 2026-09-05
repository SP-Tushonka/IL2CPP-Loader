// Per section locators. Each tests a property true of exactly one section and refuses to
// answer when more than one offset satisfies it.
#pragma once
#include <cstdint>
#include <vector>

namespace finders {

constexpr int kTypeDefSize = 0x58;

// Canonical Il2CppTypeDefinition field offsets used by the locators.
constexpr int kOffFlags        = 0x1c;
constexpr int kOffInterfaceSt  = 0x34;
constexpr int kOffIfaceOffSt   = 0x3c;
constexpr int kOffInterfaceCnt = 0x4c;
constexpr int kOffIfaceOffCnt  = 0x4e;

struct Body {
    const uint8_t* data;
    int64_t        size;
};

// The typedef array rewritten into canonical field order; the locators read it directly.
std::vector<uint8_t> canonical_typedefs(const Body& body, int64_t td_offset, int64_t td_count,
                                        uint32_t rawkey);

// vtableMethods entries are MethodDef, MethodRef, or a bare index below the type definition
// count. Returns the unique run long enough to hold the array, or -1. `edges` break ties.
int64_t find_vtable(const Body& body, int64_t td_count, int64_t size,
                    const std::vector<int64_t>& edges);

// nestedTypes holds every nested type definition exactly once, so it is found by set equality.
int64_t find_nested(const Body& body, const std::vector<uint8_t>& canon_td, int64_t td_count,
                    int64_t size);

// Per type, its interface indices are a subset of its own interfaceOffsets range. A global
// density test cannot tell base +/- 4 apart, the per type check can. Needs interfaceOffsets placed.
int64_t find_interfaces(const Body& body, const std::vector<uint8_t>& canon_td, int64_t td_count,
                        int64_t size, int64_t iface_off, int64_t iface_off_size);

}  // namespace finders
