#include "packed.h"

#include <cstring>

namespace packed {

uint32_t transform(uint32_t x) {
    const uint64_t r = ((uint64_t)(x % 2230u) * 1464223u + 1022904223u) % 0xC465321Cu;
    return (uint32_t)r;
}

uint32_t positions(uint32_t seed, int* out, uint32_t room) {
    const uint32_t count = 40u + transform(seed) % 40u;
    if (count > room || count > (uint32_t)kMaxAnswer) return 0;

    int pool[kPoolSize];
    for (int i = 0; i < kPoolSize; ++i) pool[i] = kPoolFirst + i;

    int left = kPoolSize;
    uint32_t x = seed;
    for (uint32_t i = 0; i < count; ++i) {
        x = transform(x);
        const int at = (int)(x % (uint32_t)left);
        out[i] = pool[at];
        for (int j = at; j + 1 < left; ++j) pool[j] = pool[j + 1];
        --left;
    }
    for (uint32_t i = 1; i < count; ++i) {
        const int v = out[i];
        int j = (int)i - 1;
        for (; j >= 0 && out[j] > v; --j) out[j + 1] = out[j];
        out[j + 1] = v;
    }
    return count;
}

bool plausible_block(uint32_t offset, uint32_t length) {
    return offset >= 8 && offset <= 0x180 && length >= 1 && length <= 0x100 && length % 4 == 0;
}

bool is_packed(const uint8_t* data, size_t size) {
    if (size < (size_t)kHeaderSpan * 2) return false;

    uint32_t head[2], mask[2];
    memcpy(head, data, 8);
    memcpy(mask, data + kHeaderSpan, 8);
    return plausible_block(head[0] ^ mask[0], head[1] ^ mask[1]);
}

}
