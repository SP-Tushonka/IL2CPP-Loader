# Historical loader research

This is the pre-refactor research notebook. It includes the removed 1.1/v31 path, old source filenames, and earlier conversion approaches; it is not the current build or installation guide. See the root README for the supported implementation.

# SPTushonka Loader

Boots EFT 1.1 with a decrypted il2cpp metadata image so BepInEx 6 and Il2CppInterop can run.
Verified against `1.1.0.1.46911` and `1.1.5.0.47242`, Unity 2022.3.43, il2cpp metadata v31.

Two pieces:

- **`metadec`**. Offline tool. Unpacks `global-metadata.dat` into a standard v31 image and the
  launcher delta that produces it. Run once per game build. Needs the build's `GameAssembly.dll`,
  found beside the game or given with `-g`.
- **`version.dll`**. Proxy loaded by `UnityPlayer.dll`. Fakes the BattlEye service, patches
  GameAssembly's metadata loader as it is mapped, and rewrites the v31 header in the buffer
  GameAssembly reads. The patched `global-metadata.dat` is the only changed game file.
  Everything BepInEx needs after that lives in the `modules` repo.

## Build and install

`build.bat` needs MSVC x64 (cl, ml64) and drops `metadec.exe` and `version.dll` into `build\`.
The solution builds the same two targets.

```
build\metadec.exe <copy of>\global-metadata.dat [-g GameAssembly.dll]
```

`--report` only analyses and prints the solved section layout, `--body <file>` also writes the
decoded body with the sections still in packed order, for looking at strings and tables.

Pointed at a packed file, `metadec` writes two files beside it and leaves the input alone, the
way the 4.x assembly tool treats a Managed folder:

| file | for |
|---|---|
| `global-metadata.v31.dat` | the file that replaces the packed one, read by GameAssembly, Cpp2IL and Il2CppInterop |
| `global-metadata.dat.delta` | the launcher, packed file to v31 image |

`-o` and `-d` override the paths, `--hdiffz` the delta tool, which is expected beside
`metadec.exe`. The delta uses the same hdiffz flags the assembly tool's `CreateDelta` used and
goes into the launcher's patch folder at `EscapeFromTarkov_Data/il2cpp_data/Metadata/`, where
`FilePatcher` applies it and keeps the packed original as `.spt-bak`. The packed body is
ciphertext, so the delta carries the whole image and lands around 6 MB after zstd.

For a development install without the launcher, `build\global-metadata.v31.dat` plus
`install.bat D:\SPT-5.0.0\DEV` copies the proxy and the image and keeps the packed original as
`global-metadata.dat.orig`.

The proxy forwards the real version functions by resolving them from the system `version.dll`
at attach, so no copy of it is needed beside the game.

## What the proxy does at runtime

`tushonka.log` in the game dir, rewritten each run, shows every step:

```
unityplayer: 7/7 imports hooked
battleye: BEService was asked for, answering running
sptushonka: GameAssembly.dll @ 0x...
metadata: 2/2 imports hooked
patch: sites versiongate=0x18CE0B cipher2=0x1B6430 fld_lea=0x50CCD0 cipher1=0x18CCCF scratch=0x47D9011
patch: GameAssembly accepts a canonical v31 image
metadata: v31 header rewritten in memory for GameAssembly (31971088 bytes read)
```

- **BattlEye gate.** UnityPlayer aborts before il2cpp starts unless the BattlEye service is
  running. The four service APIs in UnityPlayer's import table are swapped for hooks that report
  a running service for that one name and pass everything else through.
- **GameAssembly load.** UnityPlayer's LoadLibrary imports are hooked, so the module is caught
  between mapping and `il2cpp_init` with no polling.
- **Five patches**, each found by signature and only applied when all match exactly once.

| site | RVA on 46911 | patch |
|---|---|---|
| version gate | `0x18CE1A` | `jne` to `jmp`, accept a canonical v31 header |
| cipher stage 1 | `0x18CCCF` | `call` to 5 nops |
| cipher stage 2 | `0x1B6434` | `xor [rax],cl` to 2 nops |
| field accessor | `0x50CCD6` | `lea` disp32 redirected to an identity field table |
| field table | `0x47D9011` | 104 byte identity table written into a zero run in .rdata |

- **Metadata header.** GameAssembly reads the whole file with one `ReadFile`. Its `CreateFileW`
  and `ReadFile` imports are hooked, and in that buffer the v31 header is rewritten into the
  form the loader wants: sanity and version zeroed, pairs as `(size, offset)`, first 0x200 bytes
  XORed against the next 0x200. The file on disk stays canonical for Cpp2IL. If the file is not
  a v31 image, for instance after a launcher restore, nothing is hooked or patched and the stock
  loader runs.
- **Fault reporting.** A vectored handler writes the module, offset, registers and a rough caller
  chain of the first four access violations to the log. Unity writes no dump for these.

Only the game process does any of this. `UnityCrashHandler64.exe` loads the same DLL and gets the
forwards alone.

## The metadata container

All measured against the shipping file. `metadec --report` prints what it recovers.

**Stage 1, header.** The first `0x200` bytes are XORed against the `0x200` that follow. That
reveals a `(size, offset)` pair at `+0` locating a key blob. Each dword of the blob goes through
a fixed bit permutation (`meta::nibble`). The first output is `rawkey`, the build string follows.
`rawkey` is both the cipher key and the seed of the permutation applied to the 26 fields of
`Il2CppTypeDefinition`.

**Stage 2, body.** Everything past `0x200` is XORed with a keystream that starts as
`(i % 254) + 1` and is Fisher-Yates shuffled with one constant:

    seed = (0x3CF8479F + 0x1657A1 * reduced) mod 0xC4653218
    j    = seed mod (i + 1)

`reduced` is `rawkey` modulo `0x8BA`, so there are 2234 keystreams. `metadec` scores all of them
against the known zero tail of the file. On 46911 `reduced=315` wins with 5170/8192 hits.

**Stage 3, section table.** A v31 header carries 31 `(offset, size)` pairs. The packed file keeps
a leading run of them, 14 on 46911 and 13 on 47242, stored as `(size, offset)` with offsets biased
by `g_C` (0x88 and 0x90), and the key blob overwrites the rest. The run is an ascending subset of
the sections, but which subset changes per build, so the pair positions say nothing about which
section they hold. `tools/metadec/solver.cpp` places all 31: `typeDefinitions` from
GameAssembly's type count, then every table the typedefs point at by the counts they carry and
the metadata token high byte their records hold, chained tables (string literals, default values,
unresolved call ranges) by the chain, the string table by where the type names land, and the
last few by exact fit into what is left. Every candidate is a validated run start, and a
section that fits nowhere uniquely stops the run rather than emitting.

Stage 3 on 46911, as the solver reproduces it:

| # | section | offset | size | how |
|---|---|---:|---:|---|
| 0 | stringLiteral | 140 | 258440 | header, entries chain as (len, dataIndex) |
| 1 | stringLiteralData | 25061380 | 1041906 | ends on vtableMethods, literals read clean |
| 2 | string | 21011092 | 3980016 | printable, begins `Assembly-CSharp\0` |
| 3 | events | 964560 | 41016 | max(eventStart+count) x 24 |
| 4 | properties | 258580 | 705980 | max(propertyStart+count) x 20 |
| 5 | methods | 3301264 | 7511112 | header, 208642 x 0x24 |
| 6 | parameterDefaultValues | 10812376 | 69336 | header, monotonic |
| 7 | fieldDefaultValues | 19929704 | 370848 | header, monotonic |
| 8 | fieldAndParameterDefaultValueData | 1005576 | 2295688 | both default tables end at 2295544 |
| 9 | fieldMarshaledSizes | 10881712 | 128340 | records read as (field, type, size) |
| 10 | parameters | 11194620 | 2461896 | max(parameterStart+count) x 12 |
| 11 | fields | 17979004 | 1768980 | max(fieldStart+count) x 12, exact hole |
| 12 | genericParameters | 11019184 | 122816 | header, 7676 x 16 |
| 13 | genericParameterConstraints | 13656516 | 18752 | header, 4688 x 4 |
| 14 | genericContainers | 19747984 | 83840 | header, 5240 x 16 |
| 15 | nestedTypes | 20300552 | 47196 | `find_nested` |
| 16 | interfaces | 11147184 | 47436 | `find_interfaces` |
| 17 | vtableMethods | 26103288 | 1409304 | `find_vtable` |
| 18 | interfaceOffsets | 27512592 | 263960 | 32995 x 8, scan confirmed |
| 19 | typeDefinitions | 15226188 | 2752816 | 31282 x 0x58 from GameAssembly |
| 20 | images | 24994308 | 5840 | 146 x 0x28 |
| 21 | assemblies | 19831824 | 9344 | 146 x 0x40, exact hole |
| 22 | fieldRefs | 11142000 | 5184 | records read as (type, field) |
| 23 | referencedAssemblies | 24991108 | 3200 | 800 x 4, exact hole |
| 24 | attributeData | 13675268 | 1550918 | the end sentinel of attributeDataRange |
| 25 | attributeDataRange | 20347748 | 663344 | 82917 x 8 |
| 26 | unresolvedIndirectCallParameterTypes | 19841168 | 88536 | header |
| 27 | unresolvedIndirectCallParameterRanges | 25000148 | 61232 | records chain as (start, count) |
| 28, 29 | windowsRuntime* | 0 | 0 | empty on this game |
| 30 | exportedTypeDefinitions | 11010052 | 9132 | typedef indices, hidden inside the span the header lists for fieldMarshaledSizes |

What no section claims is the packed header, one or two alignment bytes between sections and a
short tail, 278 bytes on 46911. `--report` prints those ranges. The emitter still marks every
image as having no exported types, they are type forwarders nothing at runtime needs.

**Emitting.** Sections are relocated behind a fresh `0x108` byte header, which is safe because no
section stores an absolute file offset. `typeDefinitions` records are rewritten from the
`rawkey` permuted field order into canonical order.

## 1.3.5, Unity 6 and the packed container

`1.3.5.0.48914` changed both halves of the problem, so that build takes a different route through
the same proxy. None of the 1.1 path above applies to it. Both paths live side by side and the
metadata file on disk decides which one runs.

**GameAssembly ships enciphered** and UnityPlayer decrypts it at player init. `tools/gadec` writes a
plaintext copy, `install.bat` installs that copy, and the proxy turns UnityPlayer's decipher pass
off. `tools/gadec/README.md` has the detail.

Every address the proxy touches on this build is a constant, gated on the build it came from, and
nothing in the shipped DLL looks for anything. `sitescan` is what recovers them:

```
build\sitescan.exe <game dir>
```

It prints the block to paste into `proxy.cpp`: both UnityPlayer decipher call sites, UnityPlayer's
own build identity, and the client's. On 48914 that is `kDecipherCallRva 0xE6F2D0` and
`kDecipherVerifyRva 0xE6F2F0`, reached from the one function that takes both the `.text` and
`il2cpp` name strings, through an argument shim `.pdata` has no entry for.

**The metadata stays packed on disk.** The container moved to the one Arena uses. The masked header
span is `0x284`, the key blob's offset and length are the first two dwords, and the section table is
32 triples of `(offset, size, count)` from byte 12, so 396 bytes in all. The build string and the
seed come out of the blob as they do on 1.1.

The packer then lifts single bytes out of that header, one at a time, picking each position by
iterating the key transform over the seed. It compacts what is left, writes the key blob where the
table used to end, and pads the tail with as many zero bytes as it took, so the file size never
changes. The count is `40 + transform(seed) % 40`, 41 on 48914, and the client asks the backend for
those bytes over `/client/metadata`, keyed by `transform(seed + subKey)`. The sub key is one of ten,
chosen from a field of the file's own stat, and the backend accepts any of them.

`src/meta135.cpp` carries the original 396 byte header and the proxy answers the request from it
with no backend involved. `src/meta135_decode.cpp` undoes the whole container for `metadec`,
searching the 2230 stage 2 keys against the zero tail, whose length the header already states.
`gafinish` runs the client's own metadata init offline, which is how the shipped header is checked
against the real loader:

```
build\gafinish.exe <game dir> [-o finished.bin]
build\metadec.exe <global-metadata.dat> --report --body decoded.dat
```

On 48914 both produce the same image, 26857249 bytes, 32 sections tiling from 416 to 26857208.

A new build needs its own header. `gafinish -offsets` prints the positions the client asks for, and
the rest is a tiling problem. Every section's size follows from its count and its record size, and
the sections fill the image end to end, which pins each byte the packer took.

### The records narrowed

Every index field inside a record is now as wide as its section's count needs, by the rule
`count > 0xFFFF ? 4 : count > 0xFF ? 2 : 1`, which is how the client's own loader reads them. The
init proves the rule: it reads thirteen counts out of the header for exactly that and nothing else.
Six record types changed shape as a result, and `src/v31_135.cpp` rebuilds each one.

| record | 1.1 | 48914 | what changed |
|---|---|---|---|
| `Il2CppTypeDefinition` | 0x58 | 72 | six indices narrowed, `elementTypeIndex` gone, fields still permuted |
| `Il2CppMethodDefinition` | 0x24 | 32 | `declaringType` and `genericContainerIndex` narrowed |
| `Il2CppGenericParameter` | 16 | 14 | `ownerIndex` narrowed |
| `Il2CppGenericContainer` | 16 | 9 | owner stays a dword, `type_argc` a word, `is_method` a byte, parameter start a word |
| `Il2CppImageDefinition` | 0x28 | 36 | type and exported type ranges narrowed, two fields are zero on every record |
| `Il2CppAssemblyDefinition` | 0x40 | 68 | one dword with no v31 field, the name block after it unchanged |
| `Il2CppStringLiteral` | 8 | 4 | one offset per literal plus a terminator, the length is the next offset |

The typedef fields are permuted exactly as on 1.1, a Fisher-Yates over the declaration order driven
by one constant, and that constant is the key transform over the seed. So the order is derived, not
measured, and `metadec` needs no table for a new build.

None of this was guessed. Each start field pins down to one offset by partitioning its section
against the matching count, and `method_count`, `field_count` and the rest were identified because
their columns sum to their section's count exactly. The method table's own `declaringType` column
agrees with every typedef's method range, and the emitted image round trips: every generic container
points back at the type or method that owns it, all 7908 generic parameters name their container,
the 157 images tile all 33120 typedefs, and the literals cover their blob with no gaps.

```
build\metadec.exe <global-metadata.dat> -o build\global-metadata.unpacked.dat
install.bat <game dir>
```

`install.bat` puts that image in the Metadata folder as `global-metadata.unpacked.dat` and leaves the
file the client reads alone, because on this build the client unpacks its own. BepInEx has to be told,
or Cpp2IL reads the packed file and finds nothing:

```ini
[IL2CPP]
GlobalMetadataPath = {GameDataPath}/il2cpp_data/Metadata/global-metadata.unpacked.dat
UnityBaseLibrariesSource = 6000.5.7.zip
```

The base libraries for `6000.5.7` exist upstream. Naming the file alone keeps the launch offline, with
the zip placed in `BepInEx\unity-libs` by hand.

The version in the header is the one thing that cannot be measured, because the packer overwrites the
magic and the version with its own preamble. It is written as 107, so `metadec` proves the image is
that version before it emits: every section whose record size v107 fixes is measured against the
widths this image's own counts imply, and the sections have to tile the file. Both checks were run
against stock Unity images of three versions, where 6000.5 passes with the file covered exactly,
6000.6 fails on the image record and leaves 191 KB unclaimed, and 6000.7 fails on nineteen sections.

## Why not let the game decrypt its own file

Metadata init fails on stock files in this environment, inside a guarded branch of
`MetadataCache::Initialize` whose input is an anti-tamper value that is simply absent here. The
message it dies with, "Unable to check the client version", is the il2cpp init wrapper failing,
not a version or network check. Feeding a canonical image and patching the five sites bypasses
that whole path.

## Porting to a new build

1. `metadec <copy of the new global-metadata.dat> --report`, with `-g` if GameAssembly is not
   beside it. All three stages are automatic. Check that every section is placed and that the
   unclaimed bytes are only the header, alignment and a short tail.
2. Run it again without `--report` to emit the image and the delta, then `install.bat`.
3. The proxy's five signatures and the log line `patch: sites ...` say whether the loader still
   matches. A missing or ambiguous site applies nothing.
4. `tools/exportmap` then `tools/guardscan` rebuild `api135` and `guards135` for the new build.
   Check that no export is refused and that nothing disagrees with the side that gives itself away.
5. The rest of the port is in the `modules` repo: BepInEx regenerates the interop assemblies
   from the new image on first launch.
6. `idanames -o names.tsv -m methods.tsv` gives IDA its names and `inlinecheck` its method table.
   Run `inlinecheck` against the last build that was played through, not only the previous one, and
   retarget every `LOST` patch before testing.

## inlinecheck

`tools/inlinecheck` lists every method the plugin sources name in `AccessTools.Method`,
`PropertyGetter`, `PropertySetter`, `Constructor` or `typeof(X).GetMethod`, and counts its direct
`call` and `jmp` sites in two builds. A detour on a method the compiler inlined into its callers
installs and logs "Enabled patch" but never runs.

```
build\idanames\idanames.exe <GameAssembly.dll> <global-metadata.unpacked.dat> -m methods.tsv
inlinecheck --old <old GameAssembly.dll> <old methods.tsv> --new <new GameAssembly.dll> <new methods.tsv> <source-dir>... [--all]
```

- `LOST` had callers in the old build and has none now. It names the old callers, which are the
  methods holding the body now. Patch those, or a callee the inlined body still calls.
- `GONE` is in the old dump and missing from the new one.
- `FOLDED` shares its native body with other methods, so the detour hooks all of them.
- `--all` also prints the targets that passed and the ones it could not resolve: generic classes
  without an rva, and targets found some other way than the forms above.

A method with no direct callers in either build is normal for virtuals, Unity messages,
delegates and coroutines. Only the drop from some to none means anything. The exit code is 1
when anything is lost or gone.

## guardscan

`tools/guardscan` writes `src/api135.cpp` and `src/guards135.cpp` from a decrypted GameAssembly and
an exportmap. Needs `capstone`.

```
python tools/guardscan/guardscan.py <GameAssembly.dll> tools/exportmap/map-<build>.json [--dry-run]
```

A guarded export compares an argument against a key the caller cannot know and leaves to a helper
that returns a random value of the right shape when it does not match. Which side is which comes
from the comparator's own meaning: a key guard is a `memcmp` against a blob, so the work is on the
zero side, and a token guard hashes a per API secret, so the work is on the true side. The branch
condition says which that is.

Three checks have to agree before a thunk is emitted:

- the failure side gives itself away by tearing the frame down and leaving to a helper several
  wrappers share, and that must not contradict the comparator,
- no success path may read a register the thunk declines to set, up to the first call or tail jump,
- the field widths must add up to the record size the section states.

Simulated from entry, most of a wrapper cancels out, and 12 of the 38 reduce to the single near jump
a stock export is. That shape matters beyond tidiness: Il2CppInterop resolves `Class::FromIl2CppType`,
`Class::FromName` and `Class::GetDefaultFieldValue` by reading the one jump back out of an export, so
a thunk ending in an indirect jump sends those hooks to a signature match on unrelated code.

## Linux

Nothing here is Windows specific beyond the PE and IAT work, which Wine implements. Two things
to expect when running under Wine:

- Wine ships its own `version.dll` as a builtin. The proxy must win the name, which is the same
  `WINEDLLOVERRIDES="version=n,b"` arrangement BepInEx's doorstop needs for `winhttp`.
- The proxy resolves the real functions from the system directory, which under Wine is the
  builtin. That path is untested.
