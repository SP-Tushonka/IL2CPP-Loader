// 1.3.5 keeps global-metadata.dat packed on disk and asks the backend for the bytes the packer
// lifted out of the section table. The proxy never sees that request, because the tooling unpacks
// the file first and the client loads a stock image.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace packed {

constexpr int kHeaderSize = 396;
constexpr int kPoolFirst  = 8;
constexpr int kPoolLast   = kHeaderSize - 1;
constexpr int kPoolSize   = kPoolLast - kPoolFirst + 1;
constexpr int kMaxAnswer  = 80;

// 1.3.5 changed these from the 1.1 set. The seed comes from the key blob the file carries.
uint32_t transform(uint32_t x);

// The positions the seed samples, ascending. The client sorts them the same way, so bytes written
// back in this order land where it expects them.
uint32_t positions(uint32_t seed, int* out, uint32_t room);

bool plausible_block(uint32_t offset, uint32_t length);

constexpr int kHeaderSpan   = 0x284;
constexpr int kSectionCount = 32;
constexpr int kTableAt      = 12;

struct Decoded {
    uint32_t    seed = 0;
    uint32_t    reduced = 0;
    std::string version;
    uint32_t    inserted = 0;
    // The key blob with its dword permutation undone, which is the seed followed by the build
    // string. The client writes this over the raw blob, so the image it loads carries it decoded.
    std::vector<uint8_t> key;
    // The section table as it stood before the packer lifted bytes out of it, solved from the
    // file. Bytes 0 to 7 are the packer's own dwords and stay zero.
    uint8_t header[kHeaderSize] = {};
};

struct Section {
    uint32_t offset = 0;
    uint32_t size   = 0;
    uint32_t count  = 0;
};

// Declaration order, which is the order of the table. 1.3.5 adds typeInlineArrays after typeDefinitions.
extern const char* const kSectionNames[kSectionCount];

// Checks the first two dwords under stage 1, which is how the client decides the file is one of its own.
bool is_packed(const uint8_t* data, size_t size);

// Undoes both stages in place and puts the header bytes back, leaving a complete image. The buffer
// grows by the number of bytes the packer took out.
bool decode(std::vector<uint8_t>& buf, Decoded& out);

// Reads the section table of a decoded image.
void sections(const std::vector<uint8_t>& buf, Section out[kSectionCount]);

}
