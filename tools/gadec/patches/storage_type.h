#pragma once

// The client reports whether the game and its swap file sit on an SSD or a hard drive. Both methods return
// EDriveType.Unknown, which is 0, straight away. The rest of the replaced prologue is int3.
inline const CodePatch kDriveType{
	.name = "drive-type",
	.type = "SystemInfoExtension",
	.method = "GetDriveType",
	.params = "",
	.anchor = "40 53 48 83 EC 20 80 3D ?? ?? ?? ?? 00 75 29",
	.site = 0,
	.original = "40 53 48 83 EC 20 80 3D ?? ?? ?? ?? 00 75 29",
	// xor eax, eax / ret
	.replacement = "33 C0 C3 CC CC CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
};

inline const CodePatch kSwapDriveType{
	.name = "swap-drive-type",
	.type = "SystemInfoExtension",
	.method = "GetSwapDriveType",
	.params = "",
	.anchor = "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 41 54 41 56 41 57 48 83 EC 60",
	.site = 0,
	.original = "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18",
	// xor eax, eax / ret
	.replacement = "33 C0 C3 CC CC CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
};
