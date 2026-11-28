#include "runtime.h"
#include "build_profile.h"
#include "../src/packed.h"
#include <cstdio>
#include <cstring>

namespace loader {
// The client ships global-metadata.dat packed and decodes it on load. A stock il2cpp image is
// shipped in its place instead, which means stopping the decode and meeting the two things the
// client's own format does differently: its section table sits four bytes further in, and its
// Il2CppTypeDefinition fields are shuffled.
namespace metaheader {

constexpr uint32_t kStockMagic = 0xFAB11BAFu;
constexpr uint32_t kStockTableAt = 8;
constexpr uint32_t kTableBytes = packed::kSectionCount * 12;

uint8_t* g_module = nullptr;

// Moves the section table to where the client reads it. Everything else in a stock image is already
// what the client expects, so this is the only edit, and it fits in the space between the table's
// end and the first section.
//
// The dwords the table vacates are where the client looks for the key blob it seeds the field
// shuffle from. The shuffle is stubbed, so the seed goes nowhere, but the read still happens and has
// to land inside the image rather than wherever a stock magic number points.
extern "C" void fix_header() {
	uint8_t* buf = *(uint8_t**)(g_module + kMetadataBufferRva);
	if (!buf)
		return;

	memmove(buf + packed::kTableAt, buf + kStockTableAt, kTableBytes);

	const uint32_t at = packed::kHeaderSize;
	const uint32_t length = 20;
	const uint32_t one = 1;
	memcpy(buf, &at, 4);
	memcpy(buf + 4, &length, 4);
	memcpy(buf + 8, &one, 4);
}

bool file_is_stock() {
	const std::wstring path =
	    path_in_dir(L"EscapeFromTarkov_Data\\il2cpp_data\\Metadata\\global-metadata.dat");
	FILE* f = _wfopen(path.c_str(), L"rb");
	if (!f)
		return false;
	uint32_t magic = 0;
	const bool read = fread(&magic, 1, 4, f) == 4;
	fclose(f);
	return read && magic == kStockMagic;
}

bool install(HMODULE ga) {
	uint8_t* base = (uint8_t*)ga;
	g_module = base;

	if (!file_is_stock()) {
		logf("metadata: global-metadata.dat is not a stock image, loader left stock");
		return false;
	}

	// The stage 1 call and the key blob check are 56 bytes together, so the fixup call and a jump
	// past the check both fit where they were.
	uint8_t entry[17] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD0, 0xE9, 0, 0, 0, 0};
	void* target = (void*)&fix_header;
	memcpy(entry + 2, &target, 8);
	const int32_t over = (int32_t)(kGateEndRva - (kStage1CallRva + sizeof entry));
	memcpy(entry + 13, &over, 4);

	const uint8_t nop5[5] = {0x90, 0x90, 0x90, 0x90, 0x90};
	const uint8_t ok5[5] = {0xB0, 0x01, 0x90, 0x90, 0x90};
	const uint8_t ret1[1] = {0xC3};

	if (!write_code(base + kStage1CallRva, entry, sizeof entry, "metadata stage 1 and header fixup") ||
	    !write_code(base + kFetchCallRva, ok5, sizeof ok5, "metadata header request") ||
	    !write_code(base + kStage2CallRva, nop5, sizeof nop5, "metadata stage 2") ||
	    !write_code(base + kInsertCallRva, nop5, sizeof nop5, "metadata header insertion") ||
	    !write_code(base + kFieldShuffleRva, ret1, sizeof ret1, "typeDefinition field shuffle"))
		return false;

	logf("metadata: stock image, decode stopped and the field order left canonical");
	return true;
}

} // namespace metaheader

} // namespace loader
