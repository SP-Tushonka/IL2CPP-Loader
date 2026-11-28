# metadec-arena

Turns Escape from Tarkov Arena's packed `global-metadata.dat` into a stock il2cpp v39 file for
Cpp2IL and Il2CppDumper. Worked out on 2026-10-06 against Arena `0.6.0.0.47752`, Unity
`6000.3.6f1`. Analysis only, nothing here is loaded by the game.

## Run

```
build.bat
..\build\arena\arena-finish.exe "C:\Battlestate Games\Escape from Tarkov Arena" "<game>\EscapeFromTarkovArena_Data\il2cpp_data\Metadata\global-metadata.dat" metadata_response.json finished.dat
python emit_v39.py finished.dat global-metadata.v39.dat
```

`arena-finish` loads Arena's own `GameAssembly.dll` and calls its metadata loader on a copy of the
file, with the `/client/metadata` response supplied instead of fetched. `emit_v39.py` writes the
header and puts the type definition fields back in Unity's order. On 47752 the finished buffer
hashes to `18bcea768b7a3cec…` and the output is 32577508 bytes.

## Why metadec does not work on Arena

Arena is Unity 6000.3, so the metadata is version 39, not 31. The header holds 31
`(offset, size, count)` triples (0x17C bytes) and index fields are serialized at 1, 2 or 4 bytes
depending on the count they index (`libil2cpp/vm/MetadataDeserialization.cpp`, `GetIndexSize`).
`Il2CppTypeDefinition` is 82 bytes here, not 88. The editor's libil2cpp at
`C:\Program Files\Unity\Hub\Editor\6000.3.25f1\Editor\Data\il2cpp\libil2cpp` is the reference.

## The container, stage by stage

The loader init is `0x675FB0`. It finds the file through the two functions that reference the
`global-metadata.dat` string (`0x660900`, `0x660D50`) and keeps the buffer in the global at
`0x8D4CBA8`. Everything is control flow flattened. The `0x65F760`/`0x65FE90` pairs in every
function are opaque predicates (MT19937-64 seeded from the clock), not environment checks.

1. **Stage 1, `0x670C80`.** The first 0x284 bytes are XORed against the next 0x284 (EFT uses
   0x200). The unmasked header starts with `(307, 20, 1)`, a key blob at 307. Each blob dword goes
   through metadec's `nibble` permutation: the key `0xD1D7C8D2`, then the build string.
2. **Stage 2, body.** EFT's keystream, `(i % 254) + 1` Fisher-Yates shuffled, with Arena's
   constants: mod `0x766`, mult `0x1304D9`, add `0x72743D07`, final `0xAF03EAB8`. The winning
   reduced seed is 1533 (5155/8192 tail hits, runner-up 69). It is not `key % 0x766` (1230), so
   score it as metadec does. The constants were read by calling Arena's helper `0x6713F0`.
3. **Section table, from the server.** The file does not hold the section offsets. `0x676C20`
   hashes `key + pick` (`0x670100`), then `0x673570` reads `BackendUrl` and `-token=` from the
   command line and POSTs `{"version": "<build>", "key": "<decimal hash>"}` to
   `<BackendUrl>/client/metadata` with `Cookie: PHPSESSID=<token>`. `0x674AE0` parses the response
   into a vector that must be `40 + hash(key) % 40` bytes, 77 here. `pick` comes from a 5..14
   table indexed by a hash of a value the file loader returns. The live request used 13.
4. **Relocation, `0x671F60` and `0x677480`.** They rearrange the buffer and leave the 31 v39
   triples at byte 12 with offsets into the buffer.
5. **Type definitions.** Only `Il2CppTypeDefinition` is field shuffled, as on EFT. Methods,
   fields, parameters, events and properties are stock. The order was measured, not derived. Each
   start column's range matches its section count, and each count column sums to its section
   count exactly. `TYPEDEF_FIELDS` in `emit_v39.py` lists it.

| field | offset | field | offset |
|---|---|---|---|
| flags | 0 | property_count | 4 |
| parentIndex | 6 | vtable_count | 14 |
| namespaceIndex | 10 | interface_offsets_count | 32 |
| eventStart | 16 | event_count | 34 |
| nameIndex | 20 | interfaces_count | 36 |
| interfacesStart | 24 | field_count | 66 |
| nestedTypesStart | 28 | nested_type_count | 72 |
| propertyStart | 38 | method_count | 74 |
| fieldStart | 42 | genericContainerIndex (u16) | 76 |
| token | 46 | | |
| vtableStart | 50 | | |
| declaringTypeIndex | 54 | | |
| bitfield | 58 | | |
| methodStart | 62 | | |
| interfaceOffsetsStart | 68 | | |
| byvalTypeIndex | 78 | | |

## Capturing `/client/metadata`

The packet sniffer only logs whitelisted hosts. Arena's backend is `gw.prod.arena.tarkov.com`,
passed on the `EscapeFromTarkovArena_BE.exe` command line as
`-config={'BackendUrl':'https://gw.prod.arena.tarkov.com',...}`, so `arena.tarkov.com` is in the
sniffer's `HostWhiteList`. Start the sniffer, then launch Arena from the launcher. The request is
made once at startup, before `ArenaMainApplication.Awake`. GameAssembly uses WinHTTP with
automatic proxy and ignores certificate errors, so the sniffer's proxy catches it.

The sniffer stored a 216 byte body that decodes to the 197 byte JSON in `metadata_response.json`.
The decode step was not kept, redo it for a new capture. `0x674AE0` wants the whole JSON body, the
bare `value` gives an empty vector. Whether the value changes per session or per build is
unknown, only one capture exists.

## A new build

Every RVA in `arena-finish.cpp`, the field order and the keystream constants move with each build.
Find the init through the callers of the `global-metadata.dat` string references, the buffer
global from the store after the second of those calls, and the rest from the init's call
sequence. Recapture `/client/metadata` with the new build's request.

For an offline server the game can stay stock: answering `/client/metadata` with the captured
body lets the shipped loader decode its own file.
