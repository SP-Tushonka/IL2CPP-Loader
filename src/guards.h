// Thunks that reach a guarded API's own work without the argument its check wants.
#pragma once
#include <cstddef>
#include <cstdint>

namespace guards {

struct Thunk {
    const char* name;
    uint32_t    target_rva;
    bool        direct;
    uint8_t     code[96];
    uint32_t    code_size;
};

extern const Thunk  kThunks[];
extern const size_t kCount;

}
