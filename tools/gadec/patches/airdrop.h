#pragma once

// ServerAirDrop.ManualUpdate zeroes the crate's velocity every tick. The crate's body is kinematic, so Unity
// logs "Setting linear velocity of a kinematic body is not supported" each time. The engine call is skipped.
inline const CodePatch kAirdropVelocity{
	.name = "airdrop-velocity",
	.type = "ServerAirDrop",
	.method = "ManualUpdate",
	.params = "Single",
	.anchor = "48 8D 54 24 20 48 8B CE ?? ?? 80 BB B4 00 00 00 00",
	.site = 8,
	.original = "FF D0",
	// nop
	.replacement = "66 90",
	.expects = {},
};
