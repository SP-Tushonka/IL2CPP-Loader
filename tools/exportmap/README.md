# exportmap

Maps Arena-style obfuscated `GameAssembly.dll` export names back to `il2cpp_*` names. Needs `capstone`.

```
python exportmap.py "<game dir>" "<Unity>\...\win64_player_nondevelopment_il2cpp\UnityPlayer.dll" "<same-line Master build>\GameAssembly.dll" -o map.json
```

Arena's `UnityPlayer.dll` still loads the API with one `lea reg,[rip+name]` per export, in one
function, in source order. The stock player of the same Unity line does the same with real names.
The tool aligns the two sequences. Anchors come from a reference GameAssembly built by that line
with real names:

- Exact leaf bodies such as `mov rax,[rcx+10h]; ret` score +1 or -1.
- Matching struct reads score +0.5. These survive Arena's argument guards.

## Arena 0.6.0.0.47752

Run with Unity 6000.3.6f1, the stock 6000.3.25f1 player, and the 6000.3.25f1 Master build in
Il2CppInteropTests:

- **234 of 245 exports mapped.** 86 anchors agree and none disagree. The `method_*` block was also
  checked by hand by field offset (`return_type` +28h, `name` +18h, `token` +48h, ...).
- **2 game-only names** sit in the loader after `il2cpp_unity_liveness_free_struct`.
- **9 exports are not looked up by the player.** 7 sit in the run where the profiler API belongs,
  and the player loader skips the profiler. The other 2 are at `0x6917b0` and `0x691bb0`.

The UnityPlayer order map used before this (`function X not found` messages plus
`IL2CPP_API_NAME_n` placeholders) was wrong in places. Do not use its output.

## Guards

40 mapped APIs take an argument their 6000.3 signature does not have, and they fail without it.
These include most of Il2CppInterop's reflection calls. The output marks each one:

- `key` (23). `memcmp(extra, key, 32)` against a constant in `.rdata`. There are 21 key
  addresses for the 23 APIs.
- `token` (17). The protocol, read statically from 0.6.0.0.47752 and not yet exercised live:
  1. The first game-only loader export (`0x6ee660`, a `jmp` to `0x6eca20`) is a dispatcher
     `issue(id)`. It handles 17 live ids between 0x19 and 0x95.
  2. Each id stores `steady_clock::now()` in nanoseconds in its own thread-local slot and returns
     it.
  3. The guarded API reads that slot and clears it.
  4. It computes `BLAKE2b-256(secret ‖ 0^64 ‖ le64(token))` with a 64-byte secret per API, held as a
     constant in `.rdata`. The BLAKE2b parameter block has key length 0, and the secret is
     absorbed as an ordinary first block.
  5. It compares the result with the extra argument.
  6. Ids pair one to one with the 17 APIs, for example `0x22` with `class_from_name` and `0x2d` with
     `class_get_method_from_name`.
  7. `class_from_type` loads its secret differently and is not resolved yet.

A failed check returns poison rather than failing loudly. The `token` failure path (`0x6ef5e0` and
siblings) returns a value from a thread-local `mt19937_64` seeded by `random_device`, uniform over
[1, 2^64-1]. The `key` path returns null or the nonzero `memcmp` result. A caller that gets the
protocol wrong receives a plausible non-null pointer and crashes later.

The second game-only export (`0x36fae0`) is `xor eax,eax; ret`. The 2 unreferenced exports
(`0x6917b0`, `0x691bb0`) are not traced.
