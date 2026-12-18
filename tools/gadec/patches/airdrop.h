#pragma once

// The crate's body is kinematic, so Unity logs a warning each time its velocity is set to zero.
// Patching ServerAirDrop.ManualUpdate does nothing, because the compiler inlined it here.
inline const CodePatch kAirdropVelocity{
	.name = "airdrop-velocity",
	.type = "ClientAirDrop",
	.method = "ManualUpdate",
	.params = "Single",
	.anchor = "48 8D 55 E7 49 8B CE ?? ?? 80 BF B4 00 00 00 00",
	.site = 7,
	.original = "FF D0",
	// nop
	.replacement = "66 90",
	.expects = {},
};
