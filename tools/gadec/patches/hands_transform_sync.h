#pragma once

// Player.ArmsLateUpdate syncs transforms to physics for the local player, but only while a hands controller
// exists. Looting the weapon of a dead player removes it, and bots then fall through the ground on a Fika host.
// Two repeated class checks make room for the sync on the path without a controller.
inline const CodePatch kHandsTransformSync{
	.name = "hands-transform-sync",
	.type = "Player",
	.method = "ArmsLateUpdate",
	.params = "Single",
	// Checks that the controller in rdi is not destroyed, then loads it again from the player in rbx
	.anchor = "48 83 7F 10 00 74 66 48 8B 8B 30 0B 00 00",
	.site = -0x3F,
	.original = "80 3D ?? ?? ?? ?? 00 75 18 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? F0 83 0C 24 00 C6 05 ?? ?? ?? ?? 01 "
	            "48 85 FF 0F 84 82 00 00 00",
	// test rdi, rdi; jz +7; cmp qword ptr [rdi+10h], 0; jnz to the controller path
	// cmp byte ptr [rbx+0CA1h], 0; jz to the exit; xor ecx, ecx; call {0}; jmp to the exit; nop
	.replacement = "48 85 FF 74 07 48 83 7F 10 00 75 3A "
	               "80 BB A1 0C 00 00 00 0F 84 93 00 00 00 33 C9 E8 {0} E9 87 00 00 00 0F 1F 44 00 00",
	.expects = {
		{-0x4B, "48 8B BB 30 0B 00 00", "rdi holds the hands controller"},
		{0x46, "48 8B 8B 30 0B 00 00", "the controller path starts where the first jump lands"},
		{0x65, "80 BB A1 0C 00 00 00 74 1C", "the sync only runs for the local player"},
		{0xAC, "48 8B 5C 24 40", "the exit starts where the other jumps land"},
	},
	.targets = {{"PhysicsExtensions.Simulation", "SyncTransforms", ""}},
};
