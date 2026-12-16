#pragma once

// Bots have their head collider switched off, so its bounds are empty and the search for colliders around the head
// runs with a radius of zero. That query is about 30 times slower in PhysX than one with a real radius. The radius
// gets a minimum of 1 mm in place of a repeated class check.
inline const CodePatch kBotHeadSearch{
	.name = "bot-head-search",
	.type = "ColliderExtrusion",
	.method = "RefreshNeighbours",
	.params = "Vector3, Vector3",
	// Adds the halo to the largest extent and stores the radius
	.anchor = "F3 0F 58 43 28 F3 0F 11 43 3C 48 85 FF 0F 84 ?? ?? ?? ??",
	.site = 19,
	.original = "80 3D ?? ?? ?? ?? 00 75 18 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? F0 83 0C 24 00 C6 05 ?? ?? ?? ?? 01",
	// mov eax, 0.001 as a float; movd xmm1, eax; maxss xmm1, [rbx+3Ch]; movss [rbx+3Ch], xmm1; jmp past the check; nop
	.replacement = "B8 6F 12 83 3A 66 0F 6E C8 F3 0F 5F 4B 3C F3 0F 11 4B 3C EB 0C "
	               "0F 1F 84 00 00 00 00 00 0F 1F 40 00",
	.expects = {
		{0x21, "48 8B 6F 10 33 C0", "the collider in rdi is read where the jump lands"},
		{0x172, "F3 44 0F 10 5B 3C", "the search reads the stored radius"},
	},
};
