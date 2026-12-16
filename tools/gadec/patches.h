#pragma once
// Code patches gadec applies to the decrypted GameAssembly. Each one lives in its own header under
// patches\ and is listed in kPatches, so a patch can be added or dropped without touching the others.
// tools\gadec\README.md says how to check them and how to redo one for a new client build.
//
// Bytes are hex pairs, with ?? for a byte that moves between builds such as a call or RIP displacement.
#include <cstdint>
#include <vector>

// Bytes that must sit at an offset from the patch site, checked before anything is written
struct PatchExpect {
	int32_t offset;
	const char* bytes;
	const char* what;
};

// A method a replacement calls or jumps to. {0}, {1} and so on in the replacement become its rel32.
struct PatchTarget {
	const char* type;
	const char* method;
	const char* params;
};

struct CodePatch {
	const char* name;
	// The method exactly as idanames writes it to methods.tsv. Only that method's body is searched.
	const char* type;
	const char* method;
	const char* params;
	// Must match exactly once in the body, whether or not the patch is already applied
	const char* anchor;
	// Offset of the patched bytes from the start of the anchor
	int32_t site;
	const char* original;
	const char* replacement;
	std::vector<PatchExpect> expects;
	std::vector<PatchTarget> targets;
};

#include "patches/airdrop.h"
#include "patches/anticheat.h"
#include "patches/balaclava_spawn.h"
#include "patches/bot_aim_move.h"
#include "patches/bot_head_search.h"
#include "patches/btr_suspension.h"
#include "patches/cover_list_preload.h"
#include "patches/dead_body_check.h"
#include "patches/files_checker.h"
#include "patches/hands_transform_sync.h"
#include "patches/hw_info.h"
#include "patches/invincible_balaclava.h"
#include "patches/metrics.h"
#include "patches/storage_type.h"
#include "patches/tls_validation.h"

inline const CodePatch* const kPatches[] = {
	&kInvincibleBalaclava,
	&kBalaclavaSpawn,
	&kBalaclavaClientSpawn,
	&kDriveType,
	&kSwapDriveType,
	&kHwInfo,
	&kLoadMetrics,
	&kSendMetrics,
	&kSendMetricsJson,
	&kWebSocketCertificate,
	&kUnityTlsVerify,
	&kAnticheat,
	&kEnsureConsistency,
	&kEnsureAvailability,
	&kEnsureSize,
	&kEnsureChecksum,
	&kAirdropVelocity,
	&kBtrSuspension,
	&kHandsTransformSync,
	&kBotAimMove,
	&kUnderbarrelAimMove,
	&kBotHeadSearch,
	&kDeadBodyCheck,
	&kCoverListPreload,
};
