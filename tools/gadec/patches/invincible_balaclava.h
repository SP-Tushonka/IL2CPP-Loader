#pragma once

// ProceedDamageThroughArmor clears the damage of every hit taken while the dev balaclava is worn. It looks
// for the mask on each hit by parsing the mask's id once per worn armor piece. Jumping over that loop leaves
// its flag false, so the damage is never cleared and the parsing never runs.
inline const CodePatch kInvincibleBalaclava{
	.name = "invincible-balaclava",
	.type = "Player",
	.method = "ProceedDamageThroughArmor",
	.params = "DamageInfo&, EBodyPartColliderType, EArmorPlateCollider, Boolean",
	// Clears the blocked, deflected and balaclava flags, the last one in r15b and [rsp+50h]
	.anchor = "45 32 E4 40 32 F6 45 32 FF 44 88 7C 24 50",
	.site = 14,
	// mov r9, [rdi+0C60h] loads _preAllocatedArmorComponents to build the enumerator
	.original = "4C 8B 8F 60 0C 00 00",
	// jmp to the armor pass at site+231h, with nops over the rest of the mov
	.replacement = "E9 2C 02 00 00 90 90",
	.expects = {
		{0xC1, "84 C0 0F 84 2F 01 00 00", "MoveNext returning false leaves the loop"},
		{0x1F8, "EB 37", "the loop exit jumps to the armor pass"},
		{0x231, "45 8B EE 41 8B CE", "the armor pass starts where the jump lands"},
		{0x69B, "45 84 FF 74 04 44 89 73 04", "the damage is cleared only when r15b is set"},
	},
};
