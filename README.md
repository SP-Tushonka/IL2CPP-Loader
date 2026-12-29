# SPTushonka Loader

Native `version.dll` bootstrap for the private SPT 5 client. The current profile supports
**EFT 1.3.5.1.48982 / Unity 6000.5.7**. GameAssembly is decrypted offline, and one canonical
v107 metadata image replaces the packed file for both the client and Cpp2IL.

The previous 1.1/v31 implementation and research are preserved in
[docs/metadata-history.md](docs/metadata-history.md). They are not an alternative path in this DLL.

## Build

Run `build.bat` on Windows with Visual Studio C++ x64 tools and .NET 10 installed. The script
discovers Visual Studio through `vswhere`, or reuses an x64 developer prompt. It produces:

- `build/version.dll`
- `build/metadec.exe`, `gadec.exe`, `gafinish.exe`, and `sitescan.exe`
- `build/idanames/idanames.exe` and `build/inlinecheck/inlinecheck.exe`

`SPTushonka.Loader.slnx` builds the DLL, metadec and the two .NET tools in Debug or Release.
The standalone native utilities also have individual build scripts under `tools/`.
Both native build routes use the static MSVC runtime (`/MT`, or `/MTd` for Debug).
The DLL retains the thread notifications required by that runtime and its thread-local fault guard.
`idanames` defaults to the sibling `DEV/BepInEx/core` directory for its Cpp2IL dependencies;
override `CoreDir` when building that project against another client.

`hdiffz.exe` is optional. Put it beside metadec, or pass `--hdiffz`, when requesting a delta
with `-d`. Normal unpacking does not need it. The Python export tools require `capstone`.

## Prepare a client

Always use matching GameAssembly, UnityPlayer and metadata from the supported build.

```bat
build\gadec.exe <stock-game-dir> -o build\GameAssembly.decrypted.dll -d build\GameAssembly.dll.delta
build\metadec.exe <stock-game-dir>\EscapeFromTarkov_Data\il2cpp_data\Metadata\global-metadata.dat ^
    -o build\global-metadata.unpacked.dat -d build\global-metadata.dat.delta
install.bat <development-game-dir>
```

Both game files are patched, and both originals are kept as `.orig`:

| file | replaced with | why |
|---|---|---|
| `GameAssembly.dll` | `GameAssembly.decrypted.dll` | its code ships enciphered, and the proxy turns UnityPlayer's decipher pass off |
| `global-metadata.dat` | `global-metadata.unpacked.dat` | the stock v107 image, so the client's loader has nothing to decode and Cpp2IL reads the same file |

One image serves both. `install.bat` deletes any `global-metadata.unpacked.dat` sidecar it finds in
the game's Metadata directory, because an earlier layout kept a second copy there.

`gadec -d` diffs against the game directory's own `GameAssembly.dll`, so run it on a pristine
client. Against an install that already has the decrypted file the delta comes out empty. The same
holds for `metadec -d`, so take both deltas before `install.bat`.

In `BepInEx/config/BepInEx.cfg`:

```ini
[IL2CPP]
GlobalMetadataPath = {GameDataPath}/il2cpp_data/Metadata/global-metadata.dat
UnityBaseLibrariesSource = 6000.5.7.zip
UnityLogListening = true
```

Keep the matching Unity library ZIP in `BepInEx/unity-libs` for offline startup. `{VERSION}.zip`
names it after the running player, which is what the release assets use. The ZIP has to be the
player's own Unity version. Interop built from another version's libraries rebuilds stripped
engine methods the way that version wrote them, and they ask for icalls this player never had,
such as `AssetBundle::LoadFromFile_Internal` where Unity 6 only has `LoadFromFile_Internal_Injected`.
Delete `BepInEx/interop` after correcting it so the interop is rebuilt.

### Engine icalls

The client's `UnityPlayer.dll` registers every engine icall under a random name, re-randomised each
build, so `il2cpp_resolve_icall("UnityEngine.Application::SetLogCallbackDefined")` finds nothing on
its own. `dll/icalls.cpp` answers the real name instead. It finds the method in the metadata, reads
the random name out of the method's compiled wrapper in GameAssembly, and resolves that.
`il2cpp_add_internal_call` registers a replacement under both names.

- About 2,660 engine icalls resolve this way on both 48914 and 48982. That covers every icall the
  game's own code calls, `SetLogCallbackDefined` included, so `UnityLogListening` works.
- A method the game has no compiled body for has no wrapper to read a name from. These are the
  bodies Il2CppInterop rebuilds from `unity-libs`, such as `AssetBundle.LoadFromMemoryAsync` and
  `Time.unscaledTimeAsDouble`.
- `tools/icallnames` names those, and `dll/icall_solved.h` holds the result with the stamp of the
  player it was made for. On 48982 the table and the wrappers together answer 10,057 of the 11,151
  icalls a stock player registers.
- A random name is as long as the real one, each character a random byte modulo 62 over
  `a-zA-Z0-9`, so nothing else ties it to the icall and no function of the name recovers it.
- `icallnames.py solve` compares what functions do with their data. It follows a function's machine
  code without running it and writes down the fields it reads and writes, each as a path from an
  argument or a global, with the numbers, texts and imports it uses. The client keeps the fields of
  the engine's classes at other offsets than stock, mostly 32 bytes further along. The icalls the
  game names show where each field went. An unnamed stock function is written the way the client
  would have it and compared with the entries that have a name of its length in the same table. It
  gets a name when both are clearly each other's best. New names place more fields, so this repeats
  until nothing comes out.
- With `--before` it takes over the names of the previous client first. Two client builds keep most
  functions at the same distance to their neighbours. What lies between two functions that moved by
  the same distance moved by it as well, which settles the look-alikes. From 48982 to 48914 this
  brought over 9,988 of 10,055 names.
- At the end it hides its own names a part at a time, solves them again and corrects those all
  others speak against. The table before it had `TerrainLayer`'s `diffuseRemapMax` and
  `maskMapRemapMax` swapped, and `Tree`'s `get_data` and `set_data`. The engine's own transfer code
  names the fields and agrees with the correction.
- `icallnames.py check` hides a fifth of the names at a time. Of 10,055 names it found 7,524 again and
  none on another function.
- What stays open is mostly functions that look like another one of their length and class, or that
  touch nothing but their return value.
- The stock player is the `win64_player_nondevelopment_il2cpp` one of Unity 6000.5.7f1, the
  version the client's player reports. It registers 11,151 names in 45 tables, and the client's
  tables match them in size except for ten more entries in the core table.
- A wrapper keeps the address it resolves on first call. A replacement made after that does not
  reach the game's own calls.

`tushonka.log` names each icall answered from a table. A name read from the game's own wrapper is
not logged, there are about a hundred per start, and neither is a miss.

### Why the image is replaced

`MetadataCache::Initialize` reads the file and decodes it in three steps, with a check on the key
blob's location between the first and the second, and a request to the backend for the bytes the
packer lifted out of the header. Shipping the image already decoded leaves all of it with nothing
to do, so the proxy cuts it out: three calls become five nops each, the check is jumped, and the
request answers success where it stands. The buffer the client read is then the buffer it loads.

That costs nothing per build. The alternative, which the loader used to do, was to carry the
original 396 byte header and answer the request in process, and that needed the 41 bytes the packer
took recovered by hand for every new client. The five call sites `sitescan` finds replace it.

The client's own layout is not the stock one: its section table sits at byte 12 behind a packer
preamble, where a stock image has the magic and the version at 0 and the table at 8, and its
`Il2CppTypeDefinition` fields are permuted. There are 119 places in GameAssembly that read the
header at a compiled-in offset from the table being at 12, so a stock image on disk only works
because the proxy moves the table to 12 in the buffer and stubs the field shuffle. `gafinish
-passthrough` prints `patch section table moved to 12 for the client` where that happens.

The shipped image keeps the key blob and points byte 0 at it, because the client reads the seed from
it and the seed is what orders the `Il2CppTypeDefinition` fields. The insertions move the blob to
just past the header, so the pointer reads 396 rather than the 355 it had. Nothing minds that it is
past the 0x180 the check allows, since the check is one of the steps that no longer runs.

`gafinish -passthrough` runs the client's real `Initialize` against the installed image with those
patches, offline. It is the one check that exercises the client's own code, and a pass looks like
this:

```text
planted registration pointer into GameAssembly+0x75E11C0
patch   decode stopped, the image is taken as read
detour  open, read and fetch redirected
patch   section table moved to 12 for the client
init    returned 1
buffer  global holds <p> (ours was <p>)
types   33116 typeDefinitions of 72 bytes
types   [0] nameIndex 40 -> "<Module>"
```

`init returned 1` with type names that read as real strings is the proof that the field order the
client ends up with matches the order the image stores them in. A wrong order still returns 1, so
the names are the part that matters.

**Its buffer is not byte-identical to the installed file, and must not be.** The client normalises
the header and writes the decoded key blob back over the raw one, so on 48982 318 bytes differ, all
inside bytes 0..412, which is the 396 byte header plus the 17 it rewrites in the blob. Differences
past 416 mean something is wrong. Do not pre-apply that normalisation to the shipped image: an early
attempt did, which wiped the blob pointer, and every typeDefinition then parsed at the wrong offsets
for a `methodStart` several gigabytes out.

## DLL layout

| File | Responsibility |
|---|---|
| `dll/proxy.cpp` | DLL attachment, executable path, bootstrap dispatch |
| `dll/forwards.cpp`, `dll/forward.asm` | System version.dll forwarding |
| `dll/runtime.cpp` | Unity/GameAssembly lifecycle and required initialization stages |
| `dll/imports.cpp` | Bounded import traversal, group preflight, IAT rollback and patch writes |
| `dll/bridge.cpp` | Doorstop and CoreCLR handoff |
| `dll/resolver.cpp` | One-time address preparation, executable thunks and export lookup |
| `dll/icalls.cpp` | Engine icall lookups by real name |
| `dll/metadata.cpp` | In-process packed-header response |
| `dll/services.cpp` | Service API compatibility hooks |
| `dll/diagnostics.cpp` | Session logging, timing and separate fault reporting |
| `dll/build_profile.h` | Supported client, Unity and Doorstop identities/addresses |
| `dll/icall_solved.h` | Icall names for one UnityPlayer, see `tools/icallnames` |

The generated API tables remain in `src/exports.*` and `src/guards.*`. `guardscan` emits
sorted export names; initialization checks their ordering before binary search is used.
Resolved addresses are prepared once. Generated code is written while writable, finalized
as read/execute, and flushed before its pointers are published. Direct thunks keep the near-jump
shape Il2CppInterop expects.

Initialization has explicit NotStarted/Installing/Ready/Failed states. Required setup failures
stop the process rather than reporting success and continuing with a partial bridge. Hook groups
are checked before their first write, and repeated installation preserves the original targets.

`tushonka.log` remains the current session log. Previous logs are archived, and the three newest
are kept; active logs are not deleted. Access violations go to `tushonka.fault.<pid>.log` through a
separate file handle, with recursive reporting suppressed. A fault log nothing was written to is
deleted when the process ends, and the three newest with content are kept.
`timing:` records measure UnityPlayer setup and GameAssembly bridge setup independently.

## Wine / Proton

Wine/Proton compatibility is a design requirement. Keep the existing native DLL overrides for
the `version` proxy and Doorstop's `winhttp` proxy (the usual `version=n,b;winhttp=n,b` arrangement).
The DLL retains system-directory forwarding and the established `VirtualAlloc` near-allocation
path. It does not require `VirtualAlloc2` or select behavior by an OS-version guess. File paths
inside the DLL use the Unicode Windows APIs.

The existing early-load ordering and fallback lookup thread are deliberately retained.
System version.dll resolution still happens during attach; moving it and the other early work
out of `DllMain` requires tracing the first calls on both Windows and Wine. The worker is never
waited on from `DllMain`. This refactor does not establish that every Wine/Proton version works:
native Windows checks have run, but a live Wine/Proton game startup and raid remain to be tested.

## Tooling and porting

- `metadec <metadata> --report` validates and prints the section table without emitting anything.
  `--body <file>` writes the decoded packed-order body, `-o` the v107 image that is installed and
  that Cpp2IL reads. `-d` writes the launcher delta, which ends at the `-o` image because that is
  the file the launcher patches in place. Input/output aliases, unknown options, partial records,
  out-of-range sections and overlapping sections are rejected.
- `gadec <game-dir> -o <file> -d <delta>` decrypts GameAssembly and diffs it against the game
  directory's own copy, so it has to be run on a pristine client.
- `sitescan <game-dir>` prints the Unity sites and PE identities for `dll/build_profile.h`.
- `gafinish <game-dir> -o <file>` runs the client's metadata initialization offline; `-offsets`
  retains its diagnostic mode. `-passthrough` applies the five patches the proxy uses on a decoded
  image, which is how they are checked against the real code path without starting the game.
  Output paths are resolved before loading the client, and the ordinary output length includes the
  actual number of inserted header bytes.
- `guardscan.py <decrypted-GameAssembly> <map.json> --dry-run` checks the generated mappings
  without writing source. See `tools/exportmap/README.md` for building a map from Unity references.
- `idanames <GameAssembly> <unpacked-metadata> -o names.tsv -m methods.tsv` feeds IDA and inlinecheck.
- `inlinecheck --old <binary> <methods.tsv> --new <binary> <methods.tsv> <source-dir>...`
  reports lost callers, missing methods and shared bodies. Compare against the last build played
  through, not only the immediately previous build.
- `icallnames.py solve <UnityPlayer> <stock UnityPlayer> <decrypted GameAssembly> <names.tsv>
  build\signatures.json --before <previous UnityPlayer> tools\icallnames\icalls.tsv
  -o dll\icall_solved.h --all tools\icallnames\icalls.tsv` names the engine icalls. About 80 seconds.
  `icalls.tsv` lists every name with its random one, those of the game's wrappers included. Names
  already in the table stay when it is for the same player. `icallnames.py check` with the same first
  five arguments and `--keep dll\icall_solved.h` counts how many names it finds again when they are
  hidden, and `icallnames.py locate` with an icall's name lists the closest entries for it. Needs
  `pefile` and `capstone`.
- `dotnet run tools\icallnames\sigdump.cs <editor>\...\Variations\il2cpp\Managed
  build\signatures.json` dumps the signature of every icall. It only changes with the Unity version.
- `icallreach <DEV>\BepInEx\interop tools\icallnames\icalls.tsv <mod dll>...` lists the engine icalls a
  mod can reach that the loader cannot answer, with one call site each. `--by-name` is for a mod
  built against the Mono game.

Changing a build profile requires regenerating and checking its associated metadata/API tables.
Updating the PE identity constants alone does not port the loader.

## Porting to a new build

Done for 1.3.5.1.48982 on 2026-11-27, from 1.3.5.0.48914, in this order. Nothing here launches the
game. The owner does that, then read `DEV\tushonka.log` and `BepInEx\LogOutput.log`.

**Before anything else, take the deltas.** The launcher reinstalls `DEV` in place, so right after
an update both game files are pristine, which is the only state `gadec -d` and `metadec -d` can
diff against. The update also deletes `BepInEx`, `winhttp.dll`, `doorstop_config.ini` and `dotnet`,
so a port always has to mirror those back.

Keep the previous build. `DEV-<build>` and `ida-<build>` are the reference for every comparison
below, and `loader\build\<build>\` holds that build's outputs. Move the loose files out of
`loader\build` into such a folder before starting, or the new run overwrites them.

1. `gadec <DEV> -o build\GameAssembly.decrypted.dll -d build\GameAssembly.dll.delta`. About 25 s.
   The decryption has needed no change per build so far. This writes the plain image and delta, the
   code patches are applied in step 11 once idanames has named the methods.
2. `sitescan` against a directory holding the **decrypted** GameAssembly plus the client's
   `UnityPlayer.dll`. Against the shipped client it prints the Unity sites and then
   `the metadata sites were not recovered`, because the code it scans for is still enciphered.
   Hardlink the two files into a scratch directory and point it there. It prints 16 of the
   constants `dll/build_profile.h` needs.
3. `metadec <packed> --report`. It solves the lifted header bytes itself, so this needs no source
   change per build. The report ends with `every section carries the record v107 states` and
   `image ends at <data end> of <file size>`. `the container did not decode` means the solve found
   no layout, or more than one, see **The lifted header bytes** below.
4. `metadec <packed> -o build\global-metadata.unpacked.dat -d build\global-metadata.dat.delta`.
5. `tools\exportmap\exportmap.py <decrypted dir> <stock player> <reference GameAssembly> -o
   tools\exportmap\map-<build>.json`. All 246 export names are re-randomised every build, so this
   is never skippable. 48982 shared only 2 names with 48914. Use the stock
   `win64_player_nondevelopment_il2cpp\UnityPlayer.dll` of the nearest installed Unity on the same
   line, and a Master build of that line from `Il2CppInteropTests\Projects\<version>\Builds`. A
   healthy run reads `235 mapped (41 guarded), anchors 85 agree / 0 disagree`. Any disagreeing
   anchor invalidates the map.
6. `tools\guardscan\guardscan.py build\GameAssembly.decrypted.dll tools\exportmap\map-<build>.json`,
   with `--dry-run` first. Expect `38 thunks`, `0 refused`, `0 disagree`, and the same three
   APIs reported as guarding nothing (`gc_is_heap_ptr`, `is_debugger_attached`, `type_equals`).
   It writes `src/exports.*` and `src/guards.*`.
7. `dll/build_profile.h`. Sixteen constants come from sitescan. `kIl2CppInitRva` and
   `kIl2CppInitUtf16Rva` are in the export map under their real names. `kTypeDefReadRva` and
   `kWidthsRva` are found as described in **Finding the typedef reader** below. The Doorstop three
   describe `winhttp.dll`, so a client update leaves them alone.
8. `build.bat` by its full path from cmd. The `idanames` project references Cpp2IL out of
   `DEV\BepInEx\core`, so mirror BepInEx before this step or pass `CoreDir`.
9. Mirror BepInEx from the previous install: `config`, `core`, `patchers`, `plugins`, `unity-libs`,
   plus `doorstop_config.ini`, `winhttp.dll` and `dotnet`. Leave `interop` and `cache` out, so
   BepInEx regenerates them from the new client on first launch. Copying `plugins` brings the
   previous build's module DLLs, so overwrite them from `Modules\Build\BepInEx` once that is built.
10. `install.bat <DEV>`. It prints the client's PE pair, which must equal the `kClient` constants
    just set, or the proxy refuses to hook anything.
11. `idanames build\GameAssembly.decrypted.dll build\global-metadata.unpacked.dat -u <unity>
    -o ida-<build>\names.tsv -m ida-<build>\methods.tsv`. Roughly a minute. This is also the real
    test of the metadata: a wrong header or field order gives nonsense names rather than
    `TarkovApplication` and friends. 48982 gave 211,635 named bodies of 213,984 methods.
    Then apply the code patches with `gadec --patch build\GameAssembly.decrypted.dll -o
    build\GameAssembly.decrypted.dll --methods ida-<build>\methods.tsv -d build\GameAssembly.dll.delta
    --stock <DEV>\GameAssembly.dll.orig` and run `install.bat <DEV>` again. Every patch has to report
    `applied`. One that does not fit prints its method's rva and first bytes, and
    `tools\gadec\README.md` under **Checking and redoing a patch** says how to bring it to the new build.
12. The icall table, which needs the `names.tsv` of step 11. The proxy leaves a table made for
    another player out, so the old one does no harm until this is done. The stock player is the
    `win64_player_nondevelopment_il2cpp` `UnityPlayer.dll` of the Unity editor the client's player
    reports as its version. When Unity changed, run `sigdump.cs` first. Then run
    `icallnames.py solve` as under Tooling, with the `UnityPlayer.dll` of the previous install behind
    `--before`. It reads the old `icalls.tsv` before it writes the new one. Nearly all names have to
    carry over. Run `icallnames.py check` after it. A name it finds on another function is worth a
    look. Then `build.bat` and `install.bat` again, because the table is compiled into the proxy.
13. `gafinish <DEV> -passthrough -o build\finished-passthrough.bin`. See **Why the image is
    replaced** for what a pass looks like. gafinish carries nine RVAs of its own in
    `tools/gafinish/gafinish.cpp`, see **Carrying gafinish's RVAs** below.
14. `inlinecheck --old <prev GameAssembly> <prev methods.tsv> --new <new ...> <source-dir>...`
    over Modules, Fika-Plugin, Fika-Dedicated and ABCS. 48982 reported `0 lost, 0 gone, 1 folded`,
    and that folded hit is a known false positive, the `GetAvailableActions` overload Fika does not
    reflect for. Compare against the last build actually played through.
15. Bump `compatibleTarkovVersion` in the server's `configs/core.json`. Nothing else in the server
    carries the build number.
16. Copy `build\global-metadata.dat.delta` and `build\GameAssembly.dll.delta` into the Launcher
    repo under `SPTushonka.Core\SPT_Data\Launcher\Patches\SPT-core\`, on the branch that ships. The
    GameAssembly delta must be the one step 11 wrote, because the modules rely on its code patches.
17. Commit the port here. Releases tag this repo with the release tag, and the release workflow
    checks that the profile names the server's client version.

### Naming an icall by hand

For an icall a mod needs that has no name. The mod's exception gives it, as
`ICall with signature ... was not resolved`, and `icallreach` lists every such icall a mod can
reach before it is ever run.

1. `icallnames.py locate` with the icall's name. It lists the closest entries of the right length,
   how much each shares with the stock function, how much of the fields alone, and which other
   icalls an entry fits as well.
2. Compare the bodies of the closest ones with the stock function. A getter and its setter often
   have names of one length and sit side by side. The client's player calls helpers stock inlines
   and the reverse. Compare a field offset against a named neighbour's rather than against stock,
   because the client's fields sit further along.
3. Add the pair to `dll/icall_solved.h` and run `icallnames.py solve` again. It keeps the pair, writes
   it to `icalls.tsv` and carries it to the next build.

### The lifted header bytes

The packer removes bytes from the 396 byte header and pads the tail with as many zeroes.
`positions(seed)` says which, and the count is always `396 - block`, so it is known exactly. The
bytes themselves used to be captured once per build from the backend's `/client/metadata` answer,
then hand solved into `kHeader`. **`metadec` now solves them, so a port needs neither.**
`solve_header` in `tools/metadec/packed_decode.cpp` does it, between the two cipher stages and
putting the bytes back. `kHeader` in `src/packed.cpp` is left alone because `gafinish` still
answers the client's fetch from it.

What pins the answer:

- The surviving header bytes are in the file already, 336 of 396 on 48982, 344 on 49629.
- The section order is `permuted(transform(seed))`, the same construction `v107.cpp` uses for the
  `Il2CppTypeDefinition` field order, over 32 elements.
- Sections tile the file from byte 416, each one starting at the previous end rounded up to 4.
  The chain ends exactly at the packed file's length, and the decoded image is that plus the
  inserted count, so the tail holds that many dead zero bytes.
- A boundary may carry four bytes of padding. 48982 and 49629 have none, 49581 has one after
  `parameters`, so the solve allows it rather than requiring a flush fit.
- An empty section records the offset of whichever section follows it.
- `v107::verify`'s record sizes tie each shaped section's size to its count. Only six sections hold
  bytes or strings rather than records.
- `stringLiterals` is a monotonic offset array starting at zero, `strings` ends in a NUL, and both
  are checked against the data rather than assumed.
- `attributeDataRanges`' last entry is a sentinel whose `startOffset` is the real `attributeData`
  length, which is its **count**, and its **size** is that rounded up to 4.
- `stringLiteralData`'s count is one less than `stringLiterals`'.
- The type index width is not assumed. All three are tried and only one survives.

`strings`' count is not the number of NUL bytes in its section. The section is NUL padded, so
counting zeroes overshoots, by 839 on 48982. It comes from its own surviving bytes instead.

The solve is only accepted when exactly one layout fits. `the container did not decode` means none
did or several did, which is the signal that a build changed something the list above relies on.

The regression test is 48982, whose header the repo already carries. metadec recovers all 60 of
its lifted bytes from the packed file alone and writes an image identical to the installed one:

    metadec DEV\...\Metadata\global-metadata.dat.orig -o out.dat

`global-metadata.dat.orig` is the only packed copy left after `install.bat` overwrites the live
file, so keep it.

### Finding the typedef reader

`kFieldShuffleRva` comes from sitescan. Disassemble it and take the data address it writes, which is
a 25 byte table written as one `movups`, one `movsd` and one byte store. Scan `.text` for
rip-relative references to that table: one is the shuffle, the other is a function that reads it
byte by byte. `kTypeDefReadRva` is the next function after that one, and every call site loads
`kWidthsRva` into `r8` immediately before calling it. Use the `.pdata` exception table for exact
function bounds, because linear disassembly of a 7 MB `.text` desynchronises. This reproduced both
48914 values before being used on 48982.

### Carrying gafinish's RVAs

`gafinish` hardcodes the init, open, read, fetch, alloc, free and two insertion workers. A point
revision shifts that whole region of `.text` by one constant, so each RVA carries over by adding
the shift and checking that `.pdata` has a function start at the result with the **same byte size**.
From 48914 to 48982 the shift was `0xCB0` and all eight matched exactly, four of them
byte-identical. Derive the shift from a constant sitescan found, such as `kFieldShuffleRva`. If any
size differs, that function changed and the pattern comments above each constant are the way back.
`kBufferGlobal` is `loader::kMetadataBufferRva` and needs no separate recovery.

## Formatting and validation

`.clang-format` uses tabs for C++ indentation, four-column tab stops and a 110-column target.
`.editorconfig` keeps editor behavior consistent. Generated tables remain generator-owned.

The refactor was checked with both Visual Studio configurations and the command-line build;
synthetic IAT/state/export tests; all 38 generated thunks; all 17 version exports and forwarded
version data; all 2,230 metadata sampling seeds; malformed metadata/CLI inputs; and the DEV
client's offline tools. The temporary source test harnesses were removed after verification;
build fixtures are disposable and are not part of the shipped tooling.
The metadata emitter and GameAssembly decrypter reproduce the pre-refactor/installed outputs
byte-for-byte. `gafinish` agrees with the decoder's section table and body; its runtime-mutated
preamble and padding are intentionally compared separately.
