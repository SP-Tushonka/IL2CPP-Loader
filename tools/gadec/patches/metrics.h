#pragma once

// ClientBackendSession posts telemetry to BSG. SendLoadMetrics returns nothing, so it returns straight
// away. SendMetrics and SendMetricsJson hand back a Task that callers await, so they jump to
// Task.get_CompletedTask, which never reads rcx and returns the finished task to the caller.

inline const CodePatch kLoadMetrics{
	.name = "load-metrics",
	.type = "ClientBackendSession",
	.method = "SendLoadMetrics",
	.params = "Int32, Int32, Int32, String, Boolean",
	.anchor = "48 89 5C 24 10 48 89 6C 24 18 56 57 41 56 48 81 EC C0 00 00 00",
	.site = 0,
	.original = "48 89 5C 24 10 48 89 6C 24 18 56 57 41 56",
	// ret
	.replacement = "C3 CC CC CC CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
	.targets = {},
};

inline const CodePatch kSendMetrics{
	.name = "send-metrics",
	.type = "ClientBackendSession",
	.method = "SendMetrics",
	.params = "ClientMetrics",
	.anchor = "48 89 5C 24 18 57 48 81 EC C0 00 00 00 80 3D ?? ?? ?? ?? 00 48 8B DA 48 8B F9",
	.site = 0,
	.original = "48 89 5C 24 18 57 48 81 EC C0 00 00 00 80 3D ?? ?? ?? ?? 00",
	// jmp Task.get_CompletedTask
	.replacement = "E9 {0} CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
	.targets = {{"Task", "get_CompletedTask", ""}},
};

inline const CodePatch kSendMetricsJson{
	.name = "send-metrics-json",
	.type = "ClientBackendSession",
	.method = "SendMetricsJson",
	.params = "String, String",
	.anchor = "48 89 5C 24 18 48 89 74 24 20 57 48 81 EC C0 00 00 00",
	.site = 0,
	.original = "48 89 5C 24 18 48 89 74 24 20 57 48 81 EC C0 00 00 00",
	// jmp Task.get_CompletedTask
	.replacement = "E9 {0} CC CC CC CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
	.targets = {{"Task", "get_CompletedTask", ""}},
};
