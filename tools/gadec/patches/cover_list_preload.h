#pragma once

// Every bot gets its own list of all cover points on the map. The game prepares 30 of them while the raid loads and
// builds the rest when the bots spawn, at 3 to 8 ms each on Streets. The 38th list also makes every cover point's table
// of bots grow at once, which allocates about 125 MB in one frame. This prepares 60, so both happen while loading.
inline const CodePatch kCoverListPreload{
	.name = "cover-list-preload",
	.type = "BotsController",
	.method = "Init",
	.params = "IBotGame, IBotCreator, BotZone[], ISpawnSystem, BotLocationModifier, Boolean, Boolean, Boolean, Boolean, Boolean, IPlayersCollection, String, BotLocationEvents",
	// Passes the number of lists to PreCache
	.anchor = "48 8B 88 88 00 00 00 48 85 C9 0F 84 ?? ?? ?? ?? 45 33 C0 BA 1E 00 00 00 E8",
	.site = 19,
	.original = "BA 1E 00 00 00",
	// mov edx, 60
	.replacement = "BA 3C 00 00 00",
	.expects = {},
	.targets = {},
};
