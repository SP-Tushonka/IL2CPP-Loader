# gadec

Writes a plaintext copy of `GameAssembly.dll` for IDA, Cpp2IL and `metadec`. Worked out on
2026-11-24 against EFT `1.3.5.0.48914`, Unity `6000.5.7f1`.

```
build\gadec.exe <game dir> [-o out.dll]
```

Default output is `<game dir>\GameAssembly.decrypted.dll`. The input is never modified and no game
code runs, the tool only loads two DLLs and calls one PE-walking routine.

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
