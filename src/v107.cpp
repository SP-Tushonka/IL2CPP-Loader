// 1.3.5's metadata is a stock v107 image with two changes. The magic and version are replaced by a
// twelve byte packer preamble that pushes the section table down by four, and the
// Il2CppTypeDefinition fields are permuted. Undoing both is the whole conversion, so every record
// keeps the narrow index widths il2cpp wrote and every other section is copied untouched.
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

#include "packed.h"
#include "v107.h"

namespace v107 {

namespace {

constexpr uint32_t kMagic = 0xFAB11BAFu;
constexpr uint32_t kVersion = 107;
constexpr uint32_t kStockTableAt = 8;
constexpr uint32_t kTableBytes = packed::kSectionCount * 12;

// Il2CppTypeDefinition in declaration order, which from v35 on has no elementTypeIndex. The eight
// counts are a run of uint16, everything before them is an index or a flag word.
enum Field {
	kName,
	kNamespace,
	kByval,
	kDeclaring,
	kParent,
	kGeneric,
	kFlags,
	kFieldStart,
	kMethodStart,
	kEventStart,
	kPropertyStart,
	kNestedStart,
	kInterfaceStart,
	kVtableStart,
	kInterfaceOffsetStart,
	kMethodCount,
	kPropertyCount,
	kFieldCount,
	kEventCount,
	kNestedCount,
	kVtableCount,
	kInterfaceCount,
	kInterfaceOffsetCount,
	kBitfield,
	kToken,
	kFieldCountTotal
};

void wr32(uint8_t* p, uint32_t v) {
	memcpy(p, &v, 4);
}

uint32_t index_size(uint32_t count) {
	return count > 0xFFFFu ? 4u : (count > 0xFFu ? 2u : 1u);
}

void widths(const packed::Section* s, uint32_t out[kFieldCountTotal]) {
	for (int i = 0; i < kFieldCountTotal; ++i)
		out[i] = 4;

	// The type array lives in GameAssembly, so its index width is read off an interfaceOffset
	// record, which is one type index plus one int.
	const uint32_t record = s[18].count ? s[18].size / s[18].count : 8;
	const uint32_t type_index = record == 5 || record == 6 || record == 8 ? record - 4 : 0;
	out[kByval] = type_index;
	out[kDeclaring] = type_index;
	out[kParent] = type_index;

	out[kGeneric] = index_size(s[14].count);
	out[kFieldStart] = index_size(s[11].count);
	out[kMethodStart] = index_size(s[5].count);
	out[kEventStart] = index_size(s[3].count);
	out[kPropertyStart] = index_size(s[4].count);
	out[kNestedStart] = index_size(s[15].count);
	out[kInterfaceStart] = index_size(s[18].count);
	out[kInterfaceOffsetStart] = index_size(s[18].count);
	for (int i = kMethodCount; i <= kInterfaceOffsetCount; ++i)
		out[i] = 2;
}

// Byte offset of every field as the packer stores it. The order is one Fisher-Yates shuffle over
// the key transform of the seed.
uint32_t permuted(uint32_t seed, const uint32_t width[kFieldCountTotal], uint32_t out[kFieldCountTotal]) {
	const uint32_t base = packed::transform(seed);
	int order[kFieldCountTotal];
	for (int i = 0; i < kFieldCountTotal; ++i)
		order[i] = i;
	for (int i = 0; i < kFieldCountTotal; ++i) {
		const int from = kFieldCountTotal - 1 - i;
		const int to = (int)(base % (uint32_t)(from + 1));
		const int t = order[from];
		order[from] = order[to];
		order[to] = t;
	}
	uint32_t run = 0;
	for (int i = 0; i < kFieldCountTotal; ++i) {
		out[order[i]] = run;
		run += width[order[i]];
	}
	return run;
}

uint32_t declared(const uint32_t width[kFieldCountTotal], uint32_t out[kFieldCountTotal]) {
	uint32_t run = 0;
	for (int i = 0; i < kFieldCountTotal; ++i) {
		out[i] = run;
		run += width[i];
	}
	return run;
}

} // namespace

std::vector<Mismatch> verify(const packed::Section* s) {
	uint32_t width[kFieldCountTotal], at[kFieldCountTotal];
	widths(s, width);
	const uint32_t type_index = width[kByval];
	const uint32_t td_record = declared(width, at);

	const uint32_t method = index_size(s[5].count);
	const uint32_t param = index_size(s[10].count);
	const uint32_t field = index_size(s[11].count);
	const uint32_t gparam = index_size(s[12].count);
	const uint32_t gcontainer = index_size(s[14].count);
	const uint32_t typedef_index = index_size(s[19].count);
	const uint32_t value_data = index_size(s[8].count);

	// Record sizes v107 fixes. The sections left out hold bytes or strings, whose size says nothing.
	struct Shape {
		int section;
		uint32_t size;
	};
	const Shape shapes[] = {
	    {0, 4},
	    {3, 4 + type_index + 3 * method + 4},
	    {4, 4 + 2 * method + 4 + 4},
	    {5, 4 + typedef_index + type_index + 4 + param + gcontainer + 4 + 8},
	    {6, param + type_index + value_data},
	    {7, field + type_index + value_data},
	    {8, 1},
	    {10, 4 + 4 + type_index},
	    {11, 4 + type_index + 4},
	    {12, gcontainer + 4 + 8},
	    {13, type_index},
	    {14, 4 + 2 + 1 + gparam},
	    {15, 4},
	    {16, type_index},
	    {17, 4},
	    {18, type_index + 4},
	    {19, td_record},
	    {20, type_index + 4},
	    {21, 4 + 4 + typedef_index + 4 + typedef_index + 4 + method + 4 + 4 + 4},
	    {22, 4 + 4 + 4 + 4 + 4 + 48},
	    {23, type_index + field},
	    {24, 4},
	    {26, 8},
	    {27, type_index},
	    {28, 8},
	    {31, 4},
	};

	std::vector<Mismatch> out;
	if (type_index != 1 && type_index != 2 && type_index != 4)
		out.push_back({18, "interfaceOffsets (invalid type index width)", type_index, 4});
	for (const Shape& shape : shapes) {
		const packed::Section& sec = s[shape.section];
		if (!sec.count) {
			if (sec.size)
				out.push_back({shape.section, packed::kSectionNames[shape.section], sec.size, 0});
			continue;
		}
		const uint32_t actual = sec.size / sec.count;
		if (actual != shape.size || sec.size % sec.count != 0)
			out.push_back({shape.section, packed::kSectionNames[shape.section], actual, shape.size});
	}
	return out;
}

bool validate_layout(size_t image_size, const packed::Section* sections, std::string& err) {
	if (image_size < packed::kHeaderSize) {
		err = "image is smaller than its section table";
		return false;
	}
	std::vector<packed::Section> occupied;
	for (int i = 0; i < packed::kSectionCount; ++i) {
		const auto& section = sections[i];
		if (section.offset > image_size || section.size > image_size - section.offset ||
		    (section.size && section.offset < packed::kHeaderSize)) {
			err = std::string(packed::kSectionNames[i]) + " is outside the metadata body";
			return false;
		}
		if (section.size)
			occupied.push_back(section);
	}
	std::sort(occupied.begin(), occupied.end(),
	          [](const auto& a, const auto& b) { return a.offset < b.offset; });
	size_t end = packed::kHeaderSize;
	for (const auto& section : occupied) {
		if (section.offset < end) {
			err = "metadata sections overlap";
			return false;
		}
		end = size_t(section.offset) + section.size;
	}
	return true;
}

bool emit(const std::vector<uint8_t>& image, const packed::Section* s, uint32_t seed,
          std::vector<uint8_t>& out, std::string& err) {
	if (!validate_layout(image.size(), s, err))
		return false;
	if (!verify(s).empty()) {
		err = "section record sizes do not match v107";
		return false;
	}
	const packed::Section& typedefs = s[19];
	if (!typedefs.count) {
		err = "the image has no typeDefinitions";
		return false;
	}

	uint32_t width[kFieldCountTotal], from[kFieldCountTotal], to[kFieldCountTotal];
	widths(s, width);
	const uint32_t record = permuted(seed, width, from);
	if (declared(width, to) != record) {
		err = "the two field orders disagree on the record size";
		return false;
	}
	const uint32_t actual = typedefs.size / typedefs.count;
	if (actual != record) {
		err = "typeDefinition record is " + std::to_string(actual) + " bytes, the field widths add up to " +
		      std::to_string(record);
		return false;
	}

	uint32_t lowest = 0xFFFFFFFFu;
	for (int i = 0; i < packed::kSectionCount; ++i)
		if (s[i].size && s[i].offset < lowest)
			lowest = s[i].offset;
	if (lowest < kStockTableAt + kTableBytes) {
		err = "a section starts at " + std::to_string(lowest) + ", under the stock header";
		return false;
	}
	if (image.size() < (size_t)typedefs.offset + typedefs.size) {
		err = "the typeDefinitions section runs past the end of the image";
		return false;
	}

	out = image;
	memmove(out.data() + kStockTableAt, image.data() + packed::kTableAt, kTableBytes);
	memset(out.data() + kStockTableAt + kTableBytes, 0, packed::kTableAt - kStockTableAt);
	wr32(out.data() + 0, kMagic);
	wr32(out.data() + 4, kVersion);

	std::vector<uint8_t> row(record);
	for (uint32_t r = 0; r < typedefs.count; ++r) {
		uint8_t* dst = out.data() + typedefs.offset + (size_t)r * record;
		for (int f = 0; f < kFieldCountTotal; ++f)
			memcpy(row.data() + to[f], dst + from[f], width[f]);
		memcpy(dst, row.data(), record);
	}
	return true;
}

} // namespace v107
