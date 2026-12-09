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
- A method the game has no compiled body for has no wrapper, so its icall stays unresolved. These
  are the bodies Il2CppInterop rebuilds from `unity-libs`, such as
  `AssetBundle.LoadFromMemoryAsync` and `Time.unscaledTimeAsDouble`. Matching every one against a
  stock player by code similarity got some wrong.
- `kIcallAliases` in `dll/build_profile.h` names a few of those by hand, the IMGUI calls mods use
  for windows, tooltips and focus. The player registers them from one shuffled name table with a
  function table beside it. Each function was matched to stock by the GUIState fields and helpers
  it uses. The names change every build and are only used when the UnityPlayer stamp matches.
  `tools/icallalias` carries them to the next build by fingerprint.
- A random name is as long as the real one, each character a random byte modulo 62 over
  `a-zA-Z0-9`, so nothing else ties it to the icall and no function of the name recovers it.
  `icallalias.py solve` uses the length. An unnamed entry gets a stock name when it has that
  name's length, is registered from the same table, and lies between the same named neighbours
  in the code. Where a same length name has no place of its own, the code has to resemble the
  stock function as well. The result is `dll/icall_solved.h`, which carries the stamp of the
  player it was solved for.
- With both players decompiled in IDA, `solve --decompiled` compares each candidate's pseudocode
  with the stock function's, helpers included, instead of its bytes. Numbers are blanked. The
  client's engine structs sit 0x20 further along than stock's, so an offset proves nothing. A
  name is given where position or a count backs the code up, and never to an entry that fits it
  no better than another entry of the same length beside it. That keeps a getter and its setter
  apart when both inline the same large helper. Where as many entries as names of one length lie
  between two neighbours they pair up in order, and code that says otherwise names nothing. Such a
  pair is named without the code agreeing when both functions take the same number of arguments.
  That rule alone names 1,202 on 48982.
- Entries that share one function take the names stock gives to one function, when one of them is
  already named and the name lengths of both groups match. Whichever way round they pair up, each
  name runs the same code. The holdout counts such a swap apart from a wrong answer. A group with
  no named member is matched by its name lengths alone, when one stock group and no other client
  group has the same lengths. That names 345 on 48982.
- Code order stops there. Neighbouring functions follow stock's order, but the blocks they sit in
  do not, and a getter and its setter often swap places. Aligning a whole gap by order was wrong
  three times in four on names that were hidden, and walking out from a named entry one neighbour
  at a time was wrong 7% of the time where named entries are sparse. Neither is used.
- A Diaphora diff of the client against the stock player names a few hundred more. It matches
  whole functions by control flow, constants and callers, which is hard on thousands of
  near-identical glue functions, so only one icall in eight gets a match. `icallalias.py differ`
  keeps a match that lands on a stock icall of the entry's name length, or on a function only one
  such icall calls. Its Local affinity matches go by code order and are left out. Two of five that
  disagreed with the solver were wrong by argument count. That names 359 on 48982, 71 of them in
  the particle system.
- A getter or setter is told from its twins by the field it touches. The client moves the fields
  of a class by a fixed amount, mostly 32 bytes, and the named entries of the class show by how
  much. An entry is named when its numbers fit exactly one stock name of its length and argument
  count once that shift is taken off, among the classes of the named entries on either side of
  it. That names 97 on 48982. The class of the neighbours alone was wrong 4 times in 24, static
  getters of several classes lie mixed together.
- In a class the client did not move at all, the one entry that uses a name's exact numbers is
  that name, wherever it lies. A class counts as unmoved when three or more of its named entries
  use stock's numbers and none shows a shift. That names 27, most of them in `SystemInfo`.
  Fitting a whole class with a guessed shift was 1 to 2% wrong on classes hidden in full, and
  every miss came from the guess.
- The compiler inlines some wrappers into the methods that call them. Such an icall has no body
  the proxy could read a name from, but its name is still in those methods. `icallalias.py` gives
  it to the one stock icall of its length that one of those methods is the property of, as
  `SystemInfo.get_supportsShadows` is of `SupportsShadows`. That names 36 on both builds. 14 of
  them the solvers had found already, each with the same name. They are written to the solved
  table with the rest.
- Names are carried between client builds with `icallalias.py carry`, which finds the function
  of another build's name here and only accepts identical code with no twin on either side. All
  3,973 names both builds had were found on the same function, and it brought 56 over. On 48914
  the solvers reached 17 of the 24 names matched by hand without being given them, each on the
  entry the hand table has.
- Naming an entry by the matched functions it calls was tried on the Diaphora result and left
  out. It stayed wrong once or twice in 350 known names whatever was added to it.
- `tools/icallprobe` names getters and setters by what they do. A project built with the stock
  editor runs on the stock player and again on the client's player, where a cut down proxy turns
  the decipher pass off and answers the player's lookups of il2cpp's renamed exports. Both runs
  make the same engine objects and call the raw icalls on them. A setter writes three values and
  a getter reads after each. On the client every unnamed entry of the right table and name length
  stands in for the icall. An entry is named when it alone gives the stock answers and they
  follow what was written. Of 482 named accessors hidden from it, it put 335 back, 333 on the
  entry the table had. The other two were the table's mistakes. Its `ArticulationBody`
  `get_yDrive` and `get_zDrive` read back what `set_xDrive` and `set_yDrive` wrote. Every other
  rule compares code, and no run of the engine had checked their names before.
- `behave.py effects` does the same for methods that take and give plain values. Each candidate
  is called once with fixed arguments between two readings of every named getter of the object.
  An entry is named when it alone returns what the stock method returns and changes the getters
  the stock method changes. A getter that changes with no call made, that reads differently on
  two new objects, or that changes after one call in four gives back leftovers and is ignored.
  Of 1,195 named methods hidden from it, it put 328 back, every one on the entry the table had.
  It finds few new names. Most unnamed methods return nothing and change nothing a getter shows.
- `behave.py audit` checks names with no other entry tried. It runs every named getter and setter
  pair, and with `--methods <table>` it calls each name of that table on its own on both
  engines. It found a third bad pair in the table, `ParticleSystemRenderer` `normalDirection`,
  whose getter faults. A later pass found both on other entries. A name from icallprobe only
  stays when this check confirms it. Of 1,051 found, 24 did not pass and were left out. They
  return zero, hold leftovers, or sit in a class that is no longer called at all.
- On 48982 that leaves 1,027 names from icallprobe, 4 of them corrections. 1,220 of 1,317 named
  pairs answer alike on both engines and none fails. The rest do not follow a write on stock
  either.
- Trying an entry means calling a function with arguments meant for another one. Most wrong calls
  fault and are caught. A call that ends or hangs the player is written to
  `icallprobe_poison.txt` and never made again. Unity's bindings to the operating system are
  another matter. Windows stopped with bugcheck 0x1A, memory management, during a run that let
  `Unity.Baselib.LowLevel.Binding` through. Two things keep those out now. `DENY` in `behave.py`
  skips every bucket that could hold a binding to the system, a device or the network.
  `behave.py tables` reads the decompiled code of each client entry and marks the ones that
  reach a Windows import within four calls, 132 on 48982, and those are never called, not even
  under their own name. Each player runs in a job with a memory limit. Run it with nothing
  unsaved open. An audit before that screen existed called the clipboard setter and replaced
  what was on the clipboard.
- All of these are merged. The code rules agree on every name they share, and a name from
  icallprobe overrules them. With the 2,589 the wrappers name and the 28 named by hand the loader
  answers 8,009 of the 11,151 on 48982.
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
| `dll/build_profile.h` | Supported client, Unity and Doorstop identities/addresses, hand matched icall names |
| `dll/icall_solved.h` | Generated icall names for one UnityPlayer, see `tools/icallalias` |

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
- `icallalias.py solve <UnityPlayer> <stock UnityPlayer> <decrypted GameAssembly> <names.tsv>
  --profile dll/build_profile.h` names the engine icalls the game never calls and writes
  `dll/icall_solved.h`. `--holdout` hides a fifth of the named entries at a time and reports how
  many the solver gets right. `--decompiled <client export> <stock export>` makes it compare each
  candidate with the stock function's decompiled code, which names 3,734 on 48982 where position
  alone names 1,241. `icallalias.py merge <table> <table>... -o dll/icall_solved.h` joins the two
  into 3,811 names and leaves out any name they disagree on. `icallalias.py differ <the four
  solve inputs> --profile dll/build_profile.h --decompiled <client export> <stock export>
  --results <client_vs_stock.diaphora> -o build\icall_differ.h` turns a Diaphora diff into a
  third table. `icallalias.py carry <UnityPlayer> <table> <other UnityPlayer> <other table>
  -o build\icall_carried.h` brings names over from another client build. With all four the merge
  holds 4,369 names.
  `icallalias.py functions <UnityPlayer> [--stock] -o <rvas.json>` lists the functions to
  decompile, and `idat -A -c -S"tools\icallalias\idaexport.py <rvas.json> <export.json>"
  <UnityPlayer>` decompiles them and the helpers they call. `icallalias.py verify <UnityPlayer> dll/icall_solved.h <other
  UnityPlayer> <other icall_solved.h> --write` checks the table against another build's and drops
  any name the two builds disagree on. `icallalias.py save <UnityPlayer> dll/build_profile.h` fingerprints
  every function in the hand matched `kIcallAliases`, and `icallalias.py match <new UnityPlayer>
  --write dll/build_profile.h` finds them in a new player and rewrites the table. It only weighs
  entries whose name is as long as the icall's and whose table is as large as the old one.
  `icallalias.py locate <the four solve inputs> <icall name>...` lists the entries one icall could
  be, and `icallalias.py names <the four solve inputs> --profile dll/build_profile.h --solved
  dll/icall_solved.h -o build\icall_names.txt` writes every name the loader can answer. Needs
  `pefile` and `capstone`, and IDA with the x64 decompiler for the exports.
  `icallalias.py merge` takes `--trusted <table>` for a table from icallprobe, whose names
  overrule the others, and `--without <file>` for names to leave out. With that table the merge
  holds 5,392 names.
- `tools\icallprobe\build.bat <editor version>` builds the probe and the Unity project it is
  loaded into, under `build\icallprobe`. The probe reads its sites from `dll/build_profile.h`, so
  it is built again for every client build. The project only changes with the Unity version.
  `dotnet run tools\icallprobe\sigdump.cs <editor>\...\Variations\il2cpp\Managed
  build\icallprobe\signatures.json` dumps the signature of every icall.
  `behave.py tables <the four solve inputs> <client export> --profile dll\build_profile.h
  --solved dll\icall_solved.h -o build\icallprobe\tables.json` collects what is named, and
  `--without <file>` counts the listed names as unnamed.
  `behave.py setup build\icallprobe\project\Builds build\icallprobe\version.dll
  <DEV>\UnityPlayer.dll <tables.json> tools\exportmap\map-<build>.json <stock folder>
  <client folder>` prepares a folder for each engine.
  `behave.py audit <tables.json> <signatures.json> <stock folder> <client folder>
  -o build\icall_disputed.txt` checks the named pairs, and with `--methods <table>
  --report <json>` it also calls every name of that table on its own and lists the names that
  passed. `behave.py run` with the same four arguments and `--holdout --fold <0 to 4>
  --disputed <file>` hides a fifth of the named accessors and reports how many come back, and
  with `-o build\icall_behaved.h` it names the unnamed ones. `behave.py effects` takes the same
  arguments and does it for methods. `--report <json>` writes what a run named with its
  evidence, and `--shards` sets how many players run at once. Needs the Unity editor of the
  client's version with IL2CPP, and the .NET 10 SDK.
- `icallreach <DEV>\BepInEx\interop build\icall_names.txt <mod dll>...` lists the engine icalls a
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
   Hardlink the two files into a scratch directory and point it there. It prints 13 of the
   constants `dll/build_profile.h` needs.
3. `metadec <packed> --report`. If it prints the build string and then
   `invalid metadata layout: metadata sections overlap`, the packer lifted a different set of
   header bytes than `kHeader` in `src/packed.cpp` carries. Solve them, see **The lifted header
   bytes** below, then rebuild metadec and rerun until the report ends with
   `every section carries the record v107 states` and `image ends at <data end> of <file size>`.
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
7. `dll/build_profile.h`. Thirteen constants come from sitescan. `kIl2CppInitRva` and
   `kIl2CppInitUtf16Rva` are in the export map under their real names. `kTypeDefReadRva` and
   `kWidthsRva` are found as described in **Finding the typedef reader** below. The Doorstop three
   describe `winhttp.dll`, so a client update leaves them alone. Then run
   `tools\icallalias\icallalias.py match <DEV>\UnityPlayer.dll --write dll\build_profile.h`, which
   reads `tools\icallalias\fingerprints.json`. Any name it reports as not matched has to be matched
   by hand and added, and then `save` against the new player refreshes the fingerprints.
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
12. The solved icall table, which needs the `names.tsv` of step 11. The proxy leaves a table made
    for another player out, so the old one does no harm until this is done. Copy the previous
    `dll\icall_solved.h` to `build\<previous build>\` first, then:
    - Decompile both players. The stock one is the `win64_player_nondevelopment_il2cpp`
      `UnityPlayer.dll` of the Unity editor the client's player reports as its version, copied
      into a folder of its own with its `.pdb`. For each player run
      `tools\icallalias\icallalias.py functions <UnityPlayer.dll> -o <rvas.json>`, with `--stock`
      for the stock one, and then
      `idat -A -c -S"tools\icallalias\idaexport.py <rvas.json> <export.json>" <UnityPlayer.dll>`.
      About ten minutes a player. The exports are kept in `build\icall\`, and the stock one only
      changes with the Unity version.
    - `tools\icallalias\icallalias.py solve <DEV>\UnityPlayer.dll <stock player>
      build\GameAssembly.decrypted.dll ida-<build>\names.tsv --profile dll\build_profile.h
      --holdout -o build\icall_plain.h`. This one goes by position alone and needs no IDA. About
      25 minutes with the holdout, five without. The holdout must report no wrong answer.
    - The same command with `--decompiled <client export.json> <stock export.json>
      -o build\icall_code.h`. About five minutes, and again no wrong answer.
    - Optional, about 80 minutes for some 350 more names. Diaphora is an IDA script from
      `github.com/joxeankoret/diaphora`, 3.5.0 was used. Export each player's IDA database with
      `DIAPHORA_AUTO=1`, `DIAPHORA_EXPORT_FILE=<player>.sqlite` and
      `DIAPHORA_EXPORT_MICROCODE=False` set, running `idat -A -S"<diaphora>\diaphora.py"
      <UnityPlayer.dll.i64>`. About 15 minutes and 2 to 3 GB a player. Then, with
      `DIAPHORA_SLOW_HEURISTICS=False` set, `python <diaphora>\diaphora.py <client>.sqlite
      <stock>.sqlite -o build\icall\client-<build>-vs-stock.diaphora`. About 50 minutes. Without
      that setting it sits in its loop count heuristic for hours. Then `icallalias.py differ` as
      under Tooling, which must report no wrong match on the known names.
    - `tools\icallalias\icallalias.py merge build\icall_plain.h build\icall_code.h
      build\icall_differ.h --profile dll\build_profile.h -o dll\icall_solved.h`. They name
      different entries. A name they disagree on is left out and printed, and each one is a rule
      in the solver that needs tightening. `--profile` keeps names matched by hand out of it.
    - `tools\icallalias\icallalias.py carry <DEV>\UnityPlayer.dll dll\icall_solved.h
      <previous DEV>\UnityPlayer.dll build\<previous build>\icall_solved.h
      -o build\icall_carried.h`, then `merge` again with that file added. It brings over every
      name the previous build's table has and this one lacks, by finding the same function
      here. It must report no name on another function. About four minutes.
    - `tools\icallalias\icallalias.py verify <DEV>\UnityPlayer.dll dll\icall_solved.h
      <previous DEV>\UnityPlayer.dll build\<previous build>\icall_solved.h --write`. Every name
      both builds solved must land on the same function. `--write` drops the ones that do not.
    - Optional, about ten minutes. Read the warning under **Engine icalls** first, it makes wrong
      calls on purpose. `tools\icallprobe\build.bat`, with the editor version when Unity changed.
      Then `behave.py tables`, `setup` and `audit` as under Tooling. `behave.py run --holdout`
      for each fold with `--disputed build\icallprobe\folds.txt`. A hidden name it finds on
      another entry than the table has is a wrong name in the table. Then
      `audit --settled build\icallprobe\folds.txt -o build\icall_disputed.txt`, `tables` again
      with `--without build\icall_disputed.txt`, and `behave.py run -o build\icall_behaved.h`.
      `behave.py effects --holdout -o <table>` for the methods, which must also find no hidden
      name on another entry. `icallalias.py merge` once more with `--trusted` for each of those
      tables and `--without build\icall_disputed.txt`. Then `tables` and `setup` again and
      `audit --methods <each table> --report <json>`. No pair may fail, and every name of those
      tables that the report does not list goes into a `--without` file for a last merge.
      On 48982 the first names came from the first fold's run, because the machine stopped during
      the next one. `build\icall_behaved.h` holds the 1,027 that passed.
    - `build.bat` and `install.bat` again, because the table is compiled into the proxy.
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

For an icall a mod needs that neither table has. The mod's exception names it, as
`ICall with signature ... was not resolved`, and `icallreach` lists every such icall a mod can
reach before it is ever run.

1. `icallalias.py locate` with the icall's name. Its random name is exactly as long as the real
   one, and it is registered from the same table as the other icalls of its module, so the
   command lists the unnamed entries of that length in that table.
2. In a stock player of the same Unity line the functions of one bindings file lie in source order,
   and the client's player keeps that order. The command marks the entries that lie between the
   icall's named neighbours. The right one is among them unless the linker folded it into
   identical code elsewhere, which the command also says.
3. Compare the bodies of what is left with the stock function. A getter and its setter have names
   of one length and sit side by side, so the order and the body both have to agree. The client's
   player calls helpers stock inlines and the reverse, so the code score is only a hint. Its
   engine structs can be laid out differently, so compare a field offset against a named
   neighbour's rather than against stock. TimeManager and the LineRenderer parameters sit 0x20
   further along.
4. Add the pair to `kIcallAliases` in `dll/build_profile.h`, run `icallalias.py save` and rebuild.

### The lifted header bytes

The packer removes bytes from the 396 byte header and pads the tail with as many zeroes.
`positions(seed)` says which, and the count is always `396 - block`, so it is known exactly. The
bytes themselves used to be captured once per build from the backend's `/client/metadata` answer.
**They do not need capturing. The whole header is recoverable from the file.**

- The surviving header bytes are in the file already, 336 of 396 on 48982.
- The section order is `permuted(transform(seed))`, the same construction `v107.cpp` uses for the
  `Il2CppTypeDefinition` field order, over 32 elements. On both 48914 and 48982 this reproduces
  every offset in the table, the three empty sections included.
- Sections tile the file from byte 416, each one starting at the previous end rounded up to 4.
  The chain ends exactly at the packed file's length, and the decoded image is that plus the
  inserted count, so the tail holds that many dead zero bytes.
- An empty section records the offset of whichever section follows it.
- `v107::verify`'s record sizes tie each shaped section's size to its count. Only six sections hold
  bytes or strings rather than records.
- That leaves `attributeData` and `stringLiteralData`. `attributeDataRanges`' last entry is a
  sentinel whose `startOffset` is the real `attributeData` length, which is its **count**, and its
  **size** is that rounded up to 4. `stringLiterals` is a monotonic offset array with a trailing
  sentinel, so its last entry is `stringLiteralData`'s size and its distinct count is that
  section's count.

Write the solved 396 bytes into `kHeader` in `src/packed.cpp` and rebuild. Only the bytes at the
sampled positions are ever read, so the rest of that array is documentation. Keep bytes 0..7 zero,
and byte 8 at 1.

Worth doing properly: `metadec` should solve this itself and drop `kHeader`, which would make the
metadata step need no source change at all per build. The checks above are strong enough to assert
on, and the report would then either solve or say which constraint failed.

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
