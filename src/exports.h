// The il2cpp API names 1.3.5 no longer exports, with the addresses tools/exportmap recovered.
#pragma once
#include <cstddef>
#include <cstdint>

namespace exports {

struct Entry {
    const char* name;
    uint32_t    rva;
    bool        guarded;
};

extern const Entry  kTable[];
extern const size_t kCount;

}
