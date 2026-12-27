#pragma once
#include <cstdint>

// Supported EFT 1.3.5.1.48982 / Unity 6000.5.7 build. sitescan prints every constant below except
// the il2cpp_init pair and the Doorstop three; exportmap/guardscan produce the API tables in src/.
// The export map names the il2cpp_init pair. The Doorstop three describe winhttp.dll, so a client
// update does not move them.
namespace loader {
constexpr uint32_t kIl2CppInitRva = 0x669B30;
constexpr uint32_t kIl2CppInitUtf16Rva = 0x669BC0;
constexpr uint32_t kDoorstopStamp = 0x6AD60F3A;
constexpr uint32_t kDoorstopSizeOfImage = 0x0000B000;
constexpr uint32_t kDoorstopHookRva = 0x25E8;
constexpr uint32_t kUnityTimeDateStamp = 0x6B03EBBC;
constexpr uint32_t kUnitySizeOfImage = 0x02244000;
constexpr uint32_t kDecipherCallRva = 0xE6ECD0;
constexpr uint32_t kDecipherVerifyRva = 0xE6ECF0;
constexpr uint32_t kPaddingCopyRva = 0xBAA9E2;
constexpr uint32_t kPaddingReadRva = 0xBAAA2F;
constexpr uint32_t kShuffleCopyRva = 0x130DE9;
constexpr uint32_t kTableGrowRva = 0x161B5F;
constexpr uint32_t kClientTimeDateStamp = 0x6B085386;
constexpr uint32_t kClientSizeOfImage = 0x07E96000;

// MetadataCache::Initialize decodes the file it just read in three steps, with a check on the key
// blob's location between the first and the second. The shipped image is a stock one, so each call
// becomes five nops and the check is jumped over. The stage 1 call site and the check together are
// 56 bytes, which is where the header fixup call goes.
constexpr uint32_t kStage1CallRva = 0x5FA71E;
constexpr uint32_t kGateEndRva = 0x5FA756;
constexpr uint32_t kFetchCallRva = 0x5FA827;
constexpr uint32_t kStage2CallRva = 0x5FA841;
constexpr uint32_t kInsertCallRva = 0x5FA856;

// Where Initialize leaves the image it read.
constexpr uint32_t kMetadataBufferRva = 0x75E11A0;

// The client reads Il2CppTypeDefinition fields through a 25 byte table of offsets, which it builds
// by shuffling 0..24 with a seed. The shuffle is this one function, and the table it writes into
// already holds 0..24 in the file, so stubbing it leaves the fields in declaration order, which is
// the order a stock image stores them in. It is called from one place and does nothing else.
constexpr uint32_t kFieldShuffleRva = 0x5DFA60;

// The client's own typeDefinition reader and the index widths it reads through, which gafinish
// uses to check that a shipped image parses the way the client expects. The reader is the function
// after the one that reads the shuffled table byte by byte, and every caller loads the widths
// table into r8 before the call.
constexpr uint32_t kTypeDefReadRva = 0x5DFF40;
constexpr uint32_t kWidthsRva = 0x75E1490;

// Random names of engine icalls the game never calls, each matched by hand to its function in this
// player. A random name is always as long as the real one.
struct IcallAlias {
	const char* engine;
	const char* registered;
};
} // namespace loader
