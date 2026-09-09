// Solves the v31 section layout of a decoded body. The packed header keeps an ascending subset
// of the 31 sections as (size, offset) pairs. Every other section sits in the holes between
// them. Sizes come from the typeDefinitions table and the tables it points at, positions from
// record checks, and the last few from what is left over.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "../../src/v31.h"

namespace solver {

struct Input {
    const std::vector<uint8_t>* body = nullptr;
    uint32_t rawkey = 0;
    uint32_t g_C = 0;
    int64_t  td_count = 0;     // from GameAssembly, highest klassIndex + 1
    int64_t  types_count = 0;  // Il2CppMetadataRegistration::typesCount
};

struct Span {
    uint32_t offset;
    uint32_t size;
};

// Header pairs in file order, offsets already unbiased.
std::vector<Span> header_pairs(const std::vector<uint8_t>& body, uint32_t g_C);

// Fills `out`. Every section the solver could not place is reported through `log` and leaves
// `out.ok` false. `slack` receives the byte ranges no section claims.
bool solve(const Input& in, v31::Layout& out, std::vector<Span>& slack, void (*log)(const char*));

}  // namespace solver
