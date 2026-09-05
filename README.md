# SPTushonka Loader

Boots EFT 1.1 with a decrypted il2cpp metadata image so BepInEx 6 and Il2CppInterop can run.
Verified against `1.1.0.1.46911`, Unity 2022.3.43, il2cpp metadata v31.

Two pieces:

- **`metadec`**. Offline tool. Unpacks `global-metadata.dat` into a standard v31 image and the
  launcher delta that produces it. Run once per game build.
- **`version.dll`**. Proxy loaded by `UnityPlayer.dll`. Fakes the BattlEye service, patches
  GameAssembly's metadata loader as it is mapped, and rewrites the v31 header in the buffer
  GameAssembly reads. The patched `global-metadata.dat` is the only changed game file.
  Everything BepInEx needs after that lives in the `modules` repo.

## Build and install

`build.bat` needs MSVC x64 (cl, ml64) and drops `metadec.exe` and `version.dll` into `build\`.
The solution builds the same two targets.

```
build\metadec.exe <copy of>\global-metadata.dat
```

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
only a leading run of 14, stored as `(size, offset)` with offsets biased by `g_C` (0x88 on 46911),
and the key blob overwrites the rest. The other 17 sections were placed by measurement, and the
result is the `kKnown` table in `tools/metadec/main.cpp`, keyed on `rawkey` so another build is
refused rather than mis-emitted.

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
| 9 | fieldMarshaledSizes | 10881712 | 137472 | records read as (field, type, size) |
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
| 24 | attributeData | 13675268 | 1550920 | max startOffset + final blob |
| 25 | attributeDataRange | 20347748 | 663344 | 82917 x 8 |
| 26 | unresolvedIndirectCallParameterTypes | 19841168 | 88536 | header |
| 27 | unresolvedIndirectCallParameterRanges | 25000148 | 61232 | records chain as (start, count) |
| 28 to 30 | windowsRuntime*, exportedTypeDefinitions | 0 | 0 | absent, see below |

`exportedTypeDefinitions` is dropped by the packer. The 28 populated sections account for all but
278 bytes of the original, so the data is gone rather than hidden. The emitter marks every image
as having no exported types so no consumer walks an empty table. They are type forwarders, which
nothing at runtime needs.

**Emitting.** Sections are relocated behind a fresh `0x108` byte header, which is safe because no
section stores an absolute file offset. `typeDefinitions` records are rewritten from the
`rawkey` permuted field order into canonical order.

## Why not let the game decrypt its own file

Metadata init fails on stock files in this environment, inside a guarded branch of
`MetadataCache::Initialize` whose input is an anti-tamper value that is simply absent here. The
message it dies with, "Unable to check the client version", is the il2cpp init wrapper failing,
not a version or network check. Feeding a canonical image and patching the five sites bypasses
that whole path.

## Porting to a new build

1. `metadec <new global-metadata.dat> --report -g GameAssembly.dll`. Stages 1 and 2 are
   automatic. A new `rawkey` means a new `kKnown` row.
2. Place the 14 header sections, then `typeDefinitions` from GameAssembly's type count, then the
   count derived sections, then the tail with `--locate`. `--locate` still takes the
   typeDefinitions offset and count as constants in `main.cpp`.
3. Confirm the tiling closes on the file end and every section validates, then emit.
4. The proxy's five signatures and the log line `patch: sites ...` say whether the loader still
   matches. A missing or ambiguous site applies nothing.

## Linux

Nothing here is Windows specific beyond the PE and IAT work, which Wine implements. Two things
to expect when running under Wine:

- Wine ships its own `version.dll` as a builtin. The proxy must win the name, which is the same
  `WINEDLLOVERRIDES="version=n,b"` arrangement BepInEx's doorstop needs for `winhttp`.
- The proxy resolves the real functions from the system directory, which under Wine is the
  builtin. That path is untested.
