# gadec

Writes a plaintext copy of `GameAssembly.dll` for IDA, Cpp2IL and `metadec`. Worked out on
2026-11-24 against EFT `1.3.5.0.48914`, Unity `6000.5.7f1`.

```
build\gadec.exe <game dir> [-o out.dll] [-d out.delta] [patch options]
build\gadec.exe --patch <decrypted.dll> -o out.dll [-d out.delta --stock <shipped GameAssembly.dll>]
build\gadec.exe --verify <decrypted.dll> [patch options]
build\gadec.exe --list-patches

patch options: --methods ida-<build>\methods.tsv [--skip-patch <name>]... [--no-patches]
```

Default output is `<game dir>\GameAssembly.decrypted.dll`. The input is never modified and no game
code runs, the tool only loads two DLLs and calls one PE-walking routine. With `--methods` the code
patches below are applied to the output before it is written. Without it the output is the plain
decrypted image, which is what a port has before idanames runs.

## What 1.3.5 changed

The shipped `GameAssembly.dll` has both code sections (`.text` and `il2cpp`, 95 MB together)
enciphered, its entry point replaced with `mov eax, 1; retn` and its TLS callback with `retn`. Only
`.rdata`, `.data` and `.pdata` are readable, which is why signature scans and IDA find nothing.

**UnityPlayer does the decryption**, with nothing from BattlEye or the backend. At player init it:

1. builds a `PeFormat` view over the mapped GameAssembly,
2. deciphers the 1024-byte record table in `.data`, found by a 32-byte marker,
3. deciphers `.text` and `il2cpp`, each resolved by section name, zeroing relocation targets, the
   entry point and the TLS callbacks first so the result does not depend on the load base,
4. applies the table's records, which restore the entry point and the TLS callback.

`gadec` loads both modules and calls that one routine, so the cipher itself never has to be
reversed. A build that changes it keeps working as long as the shape below holds.

## Nothing is hardcoded

Every address is resolved at run time, so a new build needs no edits:

| needed | how it is found |
|---|---|
| the patcher | the only function taking RIP-relative references to both the `.text` and `il2cpp` name strings, with `.pdata` giving the enclosing function |
| Unity's memory manager global | the first `mov rcx, [rip+disp]` in a function that references the `"Overloaded New"` string |
| the allocate core | the single `call rel32` in that same wrapper |
| the free core | the most called target among every other function that loads the manager global |

A process that never started the engine has a null memory manager, and the decrypt path both
allocates and frees, so both cores are detoured to the CRT for the one shot. Nothing is freed, the
process ends first.

On 48914 that resolves to patcher `+0xE6C3C0`, manager global `+0x2064B38`, allocate `+0x1514660`
and free `+0x151CD00`, all printed on every run.

## Checking the result

`.text` entropy should fall from 8.00 to about 6.3 and `il2cpp` to about 6.6, the entry point should
read as a `DllMain` prologue (`48 89 5C 24 08 ...`) and the TLS callback should start with a reason
check (`83 FA 02 ...`). A failed call prints the `PeFormat` code the routine threw, 51 for a missing
section, 60 or 61 for the marker and 62 for the table size, plus the stack it faulted on.

## Code patches

Players get GameAssembly through the launcher delta, so a change made here costs nothing at run time
and needs no plugin. These replace module patches that only skipped a method or returned a constant.
Anything that calls managed code, reads config or has to be switched off by a mod stays a Harmony patch.

Each patch is one header in `patches\`, listed in `kPatches` in `patches.h`. It names its method the way
idanames writes it to `methods.tsv` (type, method and parameter list, so an overload is exact), an
anchor, the site's offset from the anchor, the original and replacement bytes, and expected bytes at
offsets from the site. Byte strings use `??` for call and RIP displacements, which move between builds.
Nothing is written unless all of these hold:

- the method has exactly one row in `methods.tsv`, and no other method shares its body,
- the anchor matches exactly once inside that method's body, before or after patching,
- the patched bytes stay inside the body, whose end comes from `.pdata`,
- the site holds the original bytes, or already holds the replacement,
- every expected byte run is in place.

A failed patch stops the run and prints the method's rva and its first 32 bytes. `--skip-patch <name>`
leaves one out and `--no-patches` writes the plain image. `--verify` runs the checks on an existing
image without writing and reports each patch as fitting, already applied or not fitting. `--patch`
applies them to an existing decrypted image, and with `-d` and `--stock` also writes the launcher delta.

| patch | method | what it does |
|---|---|---|
| `invincible-balaclava` | `Player.ProceedDamageThroughArmor` | Keeps the dev balaclava working but drops the cost of looking for it. The original built a `MongoID` from the mask's id string once per worn armor piece, two string allocations and two hex parses each time. A fixed id has a fixed timestamp and counter, so the replacement compares those two fields against immediates. |
| `balaclava-spawn` | `LocalPlayer.<Create>d__0.MoveNext` | Jumps over the loop that looks for the dev balaclava in the equipment of a spawning player. A match logged an empty error and froze the game in a jump to itself. |
| `balaclava-client-spawn` | `ClientPlayer.<OnDeserializeInitialState>d__168.MoveNext` | The same check for client players. |
| `drive-type` | `SystemInfoExtension.GetDriveType()` | Returns `EDriveType.Unknown` (0) for BSG's telemetry. |
| `swap-drive-type` | `SystemInfoExtension.GetSwapDriveType()` | Same for the swap file. |
| `hw-info` | `HWEcho.GetMetrics()` | Returns a pair of null strings through the caller's buffer in rcx. |
| `load-metrics` | `ClientBackendSession.SendLoadMetrics` | Returns without posting loading times. |
| `send-metrics` | `ClientBackendSession.SendMetrics` | Jumps to `Task.get_CompletedTask`, so callers still get a finished task. |
| `send-metrics-json` | `ClientBackendSession.SendMetricsJson` | Same. |
| `websocket-certificate` | `MobileTlsContext.ValidateCertificate` | Returns true, so the websocket accepts the server's own certificate. |
| `unitytls-verify` | `UnityTlsContext.VerifyCallback`, the instance overload | Returns `UNITYTLS_X509VERIFY_SUCCESS` (0) for the same reason. |
| `anticheat` | `AnticheatValidationOperation.RunValidation` | Calls `set_Succeed(true)` and jumps to `Task.get_CompletedTask` instead of starting BattlEye. |
| `ensure-consistency` | `ConsistencyController.EnsureConsistency`, the void overload | Returns without checking a file against BSG's manifest. |
| `ensure-availability` | `ConsistencyController.EnsureAvailability` | Same. |
| `ensure-size` | `ConsistencyController.EnsureSize` | Same. |
| `ensure-checksum` | `ConsistencyController.EnsureChecksum` | Same. |
| `airdrop-velocity` | `ClientAirDrop.ManualUpdate` | Skips the engine call that zeroes the crate's velocity every tick. The crate's body is kinematic, so each call made Unity log "Setting linear velocity of a kinematic body is not supported". The call comes from `ServerAirDrop.ManualUpdate`, which is inlined here and has no callers of its own. |
| `btr-suspension` | `VehicleSuspension.<DisableSuspension>d__21.MoveNext` | Unregisters the BTR's body from physics when its suspension goes off. The game only registers it, so physics kept simulating every frame after the BTR had stopped. |
| `hands-transform-sync` | `Player.ArmsLateUpdate` | Keeps syncing transforms to physics for the local player without a hands controller. Looting a dead host's weapon removed the controller, and bots fell through the ground for the rest of a Fika raid. |
| `bot-aim-move` | `BotAimingData.Move` | Uses the frame time of 60 FPS when deciding whether a bot moves while aiming. With the real frame time scavs lost their aim penalty above 100 FPS. |
| `underbarrel-aim-move` | `UnderbarrelLauncherBotAiming.Move` | Same for underbarrel launchers. |
| `bot-head-search` | `ColliderExtrusion.RefreshNeighbours` | Gives the search for colliders around a head a radius of at least 1 mm. Bots have that collider switched off, so every bot searched with a radius of zero each frame, which is many times slower in PhysX. |
| `dead-body-check` | `BotDeadBodyWork.CheckBodies` | Checks the distance to the nearest body before the path to it. Idle bots calculated a full path every 3 seconds, often several in one frame, and then dropped it because the body was out of sight range. |
| `cover-list-preload` | `BotsController.Init` | Prepares the cover point lists of 60 bots instead of 30 while the raid loads. Every later bot built its own list when it spawned, and the 38th also made all cover point tables grow, which allocated about 125 MB in one frame on Streets. |

A replacement can call or jump to another method. Each `{n}` in it is the rel32 to `targets[n]`, worked
out from `methods.tsv` when the patch is applied, so those patches need no change when code moves. A
target may share its body with other methods, only the patched method's own body must be its own.

The patches up to `ensure-checksum` were written against 48982 and fit 48914 unchanged at its own
addresses, so a point revision that only moves code needs nothing. The spawn checks match the mask by its
name key rather than through `ItemTemplateIds`, so a search for that field does not find them. Search the client for the
string `58ac60eb86f77401897560ff Name` as well when checking a new build.

### Checking and redoing a patch for a new build

1. Once idanames has written `ida-<build>\methods.tsv`, run
   `gadec --verify build\GameAssembly.decrypted.dll --methods ida-<build>\methods.tsv`. Every patch
   has to say `fits` or `already applied`.
2. A method that is not in `methods.tsv` was renamed, inlined or removed. Find it in the previous
   build's `methods.tsv` by its patch, then search the new one by the old method or parameter names,
   and decide from the client code whether the patch is still needed.
3. When the anchor, site or a check no longer matches, take the rva the failure prints and read the
   method, either with Cpp2ILXDX `--output-as isil --target-type <type>` or by disassembling the body
   from the decrypted image. Compare it with the previous build the same way.
4. An entry patch keeps its replacement and only needs the new prologue as `anchor` and `original`,
   with `??` over displacements and the replaced length cut on an instruction boundary of at least 14
   bytes, so a Harmony detour on the method still decodes it. A patch inside a method also needs its
   jump distance and expected offsets recounted from the new body.
5. Run `--verify` again, then a game launch, then the step in the main README that applies the patches.
