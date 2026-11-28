// Emits the stock il2cpp v107 image that 1.3.5 ships behind two changes. Cpp2IL reads v107
// natively, so nothing is converted here beyond undoing those two.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "packed.h"

namespace v107 {

// One section whose record size is not what v107 states it should be.
struct Mismatch {
	int section;
	const char* name;
	uint32_t actual;
	uint32_t expected;
};

// Measures every section whose record size v107 fixes, against the widths this image's own counts
// imply. A new client that moved the layout on shows up here rather than in a silently wrong image.
std::vector<Mismatch> verify(const packed::Section* sections);

// Validate every section's range and reject overlaps before any record is read.
bool validate_layout(size_t image_size, const packed::Section* sections, std::string& err);

bool emit(const std::vector<uint8_t>& image, const packed::Section* sections, uint32_t seed,
          std::vector<uint8_t>& out, std::string& err);

} // namespace v107
