#pragma once

// ProceedDamageThroughArmor clears the damage of a hit taken while the dev balaclava is worn. To find the
// mask it built a MongoID from the id string once per worn armor piece, which is two substrings and two hex
// parses each time. A MongoID is a timestamp and a counter, and for a fixed id both are constants, so the
// same test is two integer compares with nothing allocated.
//
// The replacement covers the loop body's first 62 bytes and jumps away from both ends, which leaves the rest
// of the body unreachable. TemplateId's offset in Item is read from the original bytes, so a build that moves
// the field fails the check instead of comparing the wrong field.
inline const CodePatch kInvincibleBalaclava{
	.name = "invincible-balaclava",
	.type = "Player",
	.method = "ProceedDamageThroughArmor",
	.params = "DamageInfo&, EBodyPartColliderType, EArmorPlateCollider, Boolean",
	// Calls ArmorComponent.Item through its vtable and skips the loop body for a null
	.anchor = "48 8B 11 48 8B 82 28 02 00 00 48 8B 92 30 02 00 00 FF D0 48 85 C0 0F 84 ?? ?? ?? ??",
	.site = 28,
	// Loads Item.TemplateId from +0E0h, then reaches ItemTemplateIds.InvincibleBalaclava to build its MongoID
	.original = "0F 10 B0 E0 00 00 00 F2 0F 10 80 F0 00 00 00 F2 0F 11 84 24 98 00 00 00 48 8B 05 ?? ?? ?? ?? "
	            "83 B8 E4 00 00 00 00 75 0F 48 8B C8 E8 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 48 8B 80 A0 00 00 00",
	// cmp [rax+0E0h] (the id's timestamp), 58AC60EBh / cmp [rax+0E8h] (its counter), 86F77401897560FFh.
	// A match sets the flag and leaves the loop at site+0F3h, a miss clears it and goes back to the loop head
	// at site-56h.
	.replacement = "81 B8 E0 00 00 00 EB 60 AC 58 75 20 48 B9 FF 60 75 89 01 74 F7 86 48 39 88 E8 00 00 00 75 0D "
	               "41 B7 01 44 88 7C 24 50 E9 C7 00 00 00 45 32 FF 44 88 7C 24 50 E9 71 FF FF FF CC CC CC CC CC",
	.expects = {
		{-0x56, "48 8B 15 ?? ?? ?? ?? 48 8D 8C 24 A8 00 00 00", "the loop head sits 56h before the site"},
		{-0x42, "84 C0 0F 84 ?? ?? ?? ??", "MoveNext returning false leaves the loop"},
		{0xB5, "66 0F 7E F0 3B 84 24 88 00 00 00", "the id's timestamp is its first dword"},
		{0xCF, "66 0F 73 DE 08 66 48 0F 7E F0 48 3B 84 24 90 00 00 00", "its counter is the eight bytes after that"},
		{0xF3, "EB 39 EB 37", "the loop's two exits sit 0F3h past the site"},
	},
};
