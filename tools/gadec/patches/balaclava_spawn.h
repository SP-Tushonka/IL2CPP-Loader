#pragma once

// Spawning a player walks its equipment for an item whose name key is "58ac60eb86f77401897560ff Name",
// the dev balaclava. A match logs an empty error and then jumps to itself forever, which freezes the game.
// Both patches jump from the head of that loop straight to its exit, so the equipment is never walked.

inline const CodePatch kBalaclavaSpawn{
	.name = "balaclava-spawn",
	.type = "LocalPlayer.<Create>d__0",
	.method = "MoveNext",
	.params = "",
	// Sets up the enumerator's finally state right before the loop head
	.anchor = "48 89 B4 24 C0 00 00 00 C6 84 24 C8 00 00 00 00 0F 1F 84 00 00 00 00 00",
	.site = 24,
	// mov r8, [rsp+0E0h] loads the enumerator at the loop head
	.original = "4C 8B 84 24 E0 00 00 00",
	// jmp to the loop exit at site+0EAh, with nops over the rest of the mov
	.replacement = "E9 E5 00 00 00 90 90 90",
	.expects = {
		{0x21, "0F 84 C3 00 00 00", "MoveNext returning false leaves the loop at site+0EAh"},
		{0x83, "48 3B C2 74 3D", "the item's name key is compared with the dev balaclava's"},
		{0xE8, "EB FE", "a match ends in a jump to itself"},
		{0xEA, "41 83 3F 00", "the loop exit starts where the jump lands"},
	},
};

inline const CodePatch kBalaclavaClientSpawn{
	.name = "balaclava-client-spawn",
	.type = "ClientPlayer.<OnDeserializeInitialState>d__168",
	.method = "MoveNext",
	.params = "",
	.anchor = "4C 89 BC 24 D0 00 00 00 C6 84 24 D8 00 00 00 00 0F 1F 80 00 00 00 00",
	.site = 23,
	// mov r8, [rsp+0B8h] loads the enumerator at the loop head
	.original = "4C 8B 84 24 B8 00 00 00",
	// jmp to the loop exit at site+144h
	.replacement = "E9 3F 01 00 00 90 90 90",
	.expects = {
		{0x21, "0F 84 1D 01 00 00", "MoveNext returning false leaves the loop at site+144h"},
		{0x83, "48 3B C2 74 3D", "the item's name key is compared with the dev balaclava's"},
		{0xE8, "EB FE", "a match ends in a jump to itself"},
		{0x144, "41 83 3E 00", "the loop exit starts where the jump lands"},
	},
};
