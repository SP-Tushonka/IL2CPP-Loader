#pragma once

// ConsistencyController checks the game files against BSG's manifest and throws for any SPT changed. Each
// void check returns straight away. The overload of EnsureConsistency that returns a Task is left alone.

inline const CodePatch kEnsureConsistency{
	.name = "ensure-consistency",
	.type = "ConsistencyController",
	.method = "EnsureConsistency",
	.params = "FileConsistencyMetadata, ConsistencyEnsuranceMode, CancellationToken",
	.anchor = "4C 89 4C 24 20 53 55 56 41 56 48 83 EC 58",
	.site = 0,
	.original = "4C 89 4C 24 20 53 55 56 41 56 48 83 EC 58",
	// ret
	.replacement = "C3 CC CC CC CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
	.targets = {},
};

inline const CodePatch kEnsureAvailability{
	.name = "ensure-availability",
	.type = "ConsistencyController",
	.method = "EnsureAvailability",
	.params = "FileConsistencyMetadata",
	.anchor = "40 57 48 83 EC 50 48 C7 44 24 60 00 00 00 00",
	.site = 0,
	.original = "40 57 48 83 EC 50 48 C7 44 24 60 00 00 00 00",
	// ret
	.replacement = "C3 CC CC CC CC CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
	.targets = {},
};

inline const CodePatch kEnsureSize{
	.name = "ensure-size",
	.type = "ConsistencyController",
	.method = "EnsureSize",
	.params = "FileConsistencyMetadata",
	.anchor = "48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 50",
	.site = 0,
	.original = "48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 50",
	// ret
	.replacement = "C3 CC CC CC CC CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
	.targets = {},
};

inline const CodePatch kEnsureChecksum{
	.name = "ensure-checksum",
	.type = "ConsistencyController",
	.method = "EnsureChecksum",
	.params = "FileConsistencyMetadata, CancellationToken",
	.anchor = "48 89 5C 24 08 48 89 74 24 10 4C 89 44 24 18",
	.site = 0,
	.original = "48 89 5C 24 08 48 89 74 24 10 4C 89 44 24 18",
	// ret
	.replacement = "C3 CC CC CC CC CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
	.targets = {},
};
