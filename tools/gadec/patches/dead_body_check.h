#pragma once

// Every 3 seconds an idle bot calculates the full path to the nearest body before it checks whether the body is within
// its see distance. Several bots often do this in the same frame, which costs up to 16 ms on Streets. This checks the
// distance first. The method's own check after the path stays in place.
inline const CodePatch kDeadBodyCheck{
	.name = "dead-body-check",
	.type = "BotDeadBodyWork",
	.method = "CheckBodies",
	.params = "",
	// Leaves when the body is not on the nav mesh
	.anchor = "44 38 67 29 0F 84 ?? ?? ?? ??",
	.site = 10,
	.original = "48 8B 43 10 48 85 C0 0F 84 ?? ?? ?? ?? 48 8B 88 18 04 00 00 48 85 C9 0F 84 ?? ?? ?? ?? "
	            "48 8B 81 50 0C 00 00 48 85 C0 0F 84 ?? ?? ?? ?? 48 8B 90 78 01 00 00 48 85 D2 0F 84 ?? ?? ?? ?? "
	            "45 33 C0 48 8D 4D 07 E8 ?? ?? ?? ?? F2 0F 10 47 44 4C 8D 45 77 8B 4F 4C 48 8D 55 E7 "
	            "F2 0F 11 45 E7 45 33 C9 F2 0F 10 00 8B 40 08 89 4D EF 48 8D 4D F7 F2 0F 11 45 F7 89 45 FF",
	// The bot's position, without null checks the method has already made
	.replacement = "48 8B 43 10 48 8B 88 18 04 00 00 48 8B 81 50 0C 00 00 48 8B 90 78 01 00 00 "
	               "45 33 C0 48 8D 4D 07 E8 {0} "
	               // movups xmm0, [rdi+10h]; movups xmm1, [rax]; subps xmm0, xmm1; dpps xmm0, xmm0, 71h
	               "0F 10 47 10 0F 10 08 0F 5C C1 66 0F 3A 40 C0 71 "
	               // Settings.FileSettings.Patrol.DEAD_BODY_SEE_DIST squared, and out when the body is farther away
	               "48 8B 4B 10 48 8B 49 68 48 8B 49 68 48 8B 49 50 F3 0F 10 89 8C 00 00 00 F3 0F 59 C9 "
	               "0F 2F C8 0F 86 31 02 00 00 "
	               // The arguments of the path search; nop
	               "0F 10 47 44 0F 11 45 E7 4C 8D 45 77 48 8D 55 E7 45 33 C9 48 8B C8 "
	               "0F 1F 80 00 00 00 00",
	.expects = {
		{0x77, "E8 ?? ?? ?? ?? 84 C0 0F 84 ?? ?? ?? ??", "the path search follows"},
		{0x174, "F3 0F 10 80 8C 00 00 00 0F 2F C1", "the original check reads the same see distance"},
		{0x28B, "4C 8B 74 24 78", "the jump lands on the way out"},
	},
	.targets = {
		{"BifacialTransform", "get_position", ""},
	},
};
