#pragma once

// A bot counts as moving for its aim when its speed times the frame time passes a threshold. Scavs at full walk
// drop below it above 100 FPS and shoot as if they stood still. Both methods use the frame time of 60 FPS instead.

inline const CodePatch kBotAimMove{
	.name = "bot-aim-move",
	.type = "BotAimingData",
	.method = "Move",
	.params = "Single",
	.anchor = "0F 28 F1 48 85 C0 75 18 48 8D 0D",
	.site = 3,
	// Resolves Time.deltaTime's engine call
	.original = "48 85 C0 75 18 48 8D 0D ?? ?? ?? ??",
	// mov eax, 1/60 as a float; movd xmm0, eax; jmp past the engine call; nop
	.replacement = "B8 89 88 88 3C 66 0F 6E C0 EB 14 90",
	.expects = {
		{0x1D, "FF D0", "the engine call returns the frame time in xmm0"},
		{0x1F, "F3 0F 10 4B 3C", "the smoothed movement is loaded where the jump lands"},
		{0x2B, "F3 0F 59 C6", "the frame time is multiplied by the speed"},
	},
};

inline const CodePatch kUnderbarrelAimMove{
	.name = "underbarrel-aim-move",
	.type = "UnderbarrelLauncherBotAiming",
	.method = "Move",
	.params = "Single",
	.anchor = "0F 28 F1 48 85 C0 75 18 48 8D 0D",
	.site = 3,
	.original = "48 85 C0 75 18 48 8D 0D ?? ?? ?? ??",
	.replacement = "B8 89 88 88 3C 66 0F 6E C0 EB 14 90",
	.expects = {
		{0x1D, "FF D0", "the engine call returns the frame time in xmm0"},
		{0x1F, "F3 0F 10 4B 3C", "the smoothed movement is loaded where the jump lands"},
		{0x2B, "F3 0F 59 C6", "the frame time is multiplied by the speed"},
	},
};
