// 1.3.5 keeps global-metadata.dat packed on disk and asks the backend for the bytes the packer
// lifted out of the section table. Which bytes they are is decided by the file's own seed, so the
// original header is carried here and the request is answered without a backend.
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

// The original section table, 32 triples of offset, size and count from byte 12 on. The first two
// dwords are the packer's own and the loader zeroes them, so they are left out.
extern const uint8_t kHeader[kHeaderSize];

// 1.3.5 changed these from the 1.1 set. The seed comes from the key blob the file carries.
uint32_t transform(uint32_t x);

// Fills `out` with the header bytes the seed asks for and returns how many, or 0 when the count
// does not fit. The client samples positions the same way and sorts them, so the bytes go back in
// ascending position order.
uint32_t answer(uint32_t seed, uint8_t* out, uint32_t room);

// The positions themselves, ascending, which the unpacker needs as well.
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
