#pragma once

// RunValidation starts BattlEye and reports through Succeed and the returned Task. The patch sets Succeed
// through its own setter, which keeps the field offset right on any build, and returns the finished task.
inline const CodePatch kAnticheat{
	.name = "anticheat",
	.type = "AnticheatValidationOperation",
	.method = "RunValidation",
	.params = "LogDelegate, IsLogLevelEnabledDelegate",
	.anchor = "48 89 5C 24 08 48 89 74 24 10 57 48 81 EC 80 00 00 00 80 3D ?? ?? ?? ?? 00",
	.site = 0,
	.original = "48 89 5C 24 08 48 89 74 24 10 57 48 81 EC 80 00 00 00 80 3D ?? ?? ?? ?? 00",
	// sub rsp, 28h / mov dl, 1 / call set_Succeed / add rsp, 28h / jmp Task.get_CompletedTask
	.replacement = "48 83 EC 28 B2 01 E8 {0} 48 83 C4 28 E9 {1} CC CC CC CC CC",
	.expects = {},
	.targets = {
		{"AnticheatValidationOperation", "set_Succeed", "Boolean"},
		{"Task", "get_CompletedTask", ""},
	},
};
