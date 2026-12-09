#pragma once

// HWEcho.GetMetrics collects hardware details for BSG's telemetry. It returns a pair of strings through a
// buffer the caller passes in rcx, so the patch writes two nulls there and returns the buffer.
inline const CodePatch kHwInfo{
	.name = "hw-info",
	.type = "HWEcho",
	.method = "GetMetrics",
	.params = "",
	.anchor = "48 89 6C 24 20 56 57 41 56 48 83 EC 50 80 3D ?? ?? ?? ?? 00 48 8B F1",
	.site = 0,
	.original = "48 89 6C 24 20 56 57 41 56 48 83 EC 50 80 3D ?? ?? ?? ?? 00",
	// xor eax, eax / mov [rcx], rax / mov [rcx+8], rax / mov rax, rcx / ret
	.replacement = "33 C0 48 89 01 48 89 41 08 48 8B C1 C3 CC CC CC CC CC CC CC",
	.expects = {
		{0x14, "48 8B F1", "the body keeps the caller's return buffer from rcx"},
	},
};
