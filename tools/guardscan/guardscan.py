"""Builds src/exports.cpp and src/guards.cpp from an exportmap and a decrypted GameAssembly.

A guarded export takes an argument its stock signature does not have, compares it against a key the
caller cannot know, and leaves to a helper that returns a random value of the right shape when the
comparison fails. The comparison is all that is in the way, so a copy of the wrapper's own frame
setup followed by a jump past the check runs the same work the real call does.

usage: guardscan.py <GameAssembly.dll> <map.json> [--src <loader src dir>] [--dry-run]
"""
import argparse, json, struct, sys
from pathlib import Path

import capstone
from capstone import x86

# Registers a thunk's prologue may write. The guard clobbers every volatile register before the
# success label is reached, so the work there reads its arguments back out of these, and a thunk
# that leaves the volatile ones alone arrives in a state the work cannot tell apart.
KEPT = {
    x86.X86_REG_RBX, x86.X86_REG_RBP, x86.X86_REG_RSI, x86.X86_REG_RDI, x86.X86_REG_RSP,
    x86.X86_REG_R12, x86.X86_REG_R13, x86.X86_REG_R14, x86.X86_REG_R15,
    x86.X86_REG_EBX, x86.X86_REG_EBP, x86.X86_REG_ESI, x86.X86_REG_EDI,
    x86.X86_REG_EFLAGS,
}
TEARDOWN = {"pop", "leave", "nop", "ret", "retn"}
MAX_CODE = 96
ZERO_TAKEN = {"jz", "je"}
NONZERO_TAKEN = {"jnz", "jne"}
CONDITIONAL = ZERO_TAKEN | NONZERO_TAKEN
MAX_PROLOGUE = 32


class Pe:
    def __init__(self, path):
        b = self.b = Path(path).read_bytes()
        pe = struct.unpack_from("<I", b, 0x3C)[0]
        table = pe + 24 + struct.unpack_from("<H", b, pe + 20)[0]
        self.sections = [struct.unpack_from("<8sIIII", b, table + 40 * i)
                         for i in range(struct.unpack_from("<H", b, pe + 6)[0])]

    def off(self, rva):
        for _, vsize, va, rsize, raw in self.sections:
            if va <= rva < va + max(vsize, rsize):
                d = rva - va
                return raw + d if d < rsize else None
        return None

    def section(self, name):
        for nm, vsize, va, rsize, raw in self.sections:
            if nm.rstrip(b"\0") == name:
                return va, vsize, raw, rsize
        return None


def runtime_functions(pe):
    """Function bounds from .pdata, which is how a wrapper's own extent is known."""
    va, vsize, raw, rsize = pe.section(b".pdata")
    out = []
    for o in range(raw, raw + rsize, 12):
        begin, end, _ = struct.unpack_from("<III", pe.b, o)
        if begin == 0 and end == 0:
            break
        out.append((begin, end))
    out.sort()
    return out


# Capstone names a register by the width it was used at, so eax and al have to answer for rax.
ROOTS = {}
for _wide, _parts in (
    (x86.X86_REG_RAX, (x86.X86_REG_EAX, x86.X86_REG_AX, x86.X86_REG_AL, x86.X86_REG_AH)),
    (x86.X86_REG_RCX, (x86.X86_REG_ECX, x86.X86_REG_CX, x86.X86_REG_CL, x86.X86_REG_CH)),
    (x86.X86_REG_RDX, (x86.X86_REG_EDX, x86.X86_REG_DX, x86.X86_REG_DL, x86.X86_REG_DH)),
    (x86.X86_REG_RBX, (x86.X86_REG_EBX, x86.X86_REG_BX, x86.X86_REG_BL, x86.X86_REG_BH)),
    (x86.X86_REG_RSI, (x86.X86_REG_ESI, x86.X86_REG_SI, x86.X86_REG_SIL)),
    (x86.X86_REG_RDI, (x86.X86_REG_EDI, x86.X86_REG_DI, x86.X86_REG_DIL)),
    (x86.X86_REG_RBP, (x86.X86_REG_EBP, x86.X86_REG_BP, x86.X86_REG_BPL)),
    (x86.X86_REG_R8, (x86.X86_REG_R8D, x86.X86_REG_R8W, x86.X86_REG_R8B)),
    (x86.X86_REG_R9, (x86.X86_REG_R9D, x86.X86_REG_R9W, x86.X86_REG_R9B)),
    (x86.X86_REG_R10, (x86.X86_REG_R10D, x86.X86_REG_R10W, x86.X86_REG_R10B)),
    (x86.X86_REG_R11, (x86.X86_REG_R11D, x86.X86_REG_R11W, x86.X86_REG_R11B)),
):
    for _part in _parts:
        ROOTS[_part] = _wide


def root(reg):
    return ROOTS.get(reg, reg)


def teardown(ins):
    """Whether an instruction only undoes the frame, so a side made of these computes nothing."""
    if ins.mnemonic in TEARDOWN:
        return True
    dst = ins.operands[0] if ins.operands else None
    if ins.mnemonic == "add" and dst and dst.type == x86.X86_OP_REG and dst.reg == x86.X86_REG_RSP:
        return True
    if ins.mnemonic == "mov" and dst and dst.type == x86.X86_OP_REG and dst.reg in KEPT:
        src = ins.operands[1]
        return src.type == x86.X86_OP_MEM and src.mem.base in (x86.X86_REG_RSP, x86.X86_REG_RBP)
    return False


def bounds(funcs, rva):
    lo, hi = 0, len(funcs) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if rva < funcs[mid][0]:
            hi = mid - 1
        elif rva >= funcs[mid][1]:
            lo = mid + 1
        else:
            return funcs[mid]
    return None


class Wrapper:
    """One export's wrapper, decoded as far as the guard decision."""

    def __init__(self, md, pe, funcs, name, rva, kind):
        self.name = name
        self.rva = rva
        self.kind = kind
        self.guard_call = None
        self.branch = None
        self.condition = None
        self.taken = None
        self.fall = None
        self.note = None
        self.success = None
        self.prologue = b""
        self.tailcall = False

        span = bounds(funcs, rva)
        if span is None:
            self.note = "no .pdata entry"
            return
        self.end = span[1]
        self.ins = self.body(md, pe, rva, span[1])
        if not self.ins:
            self.note = "no code"
            return

        # The guard is the first call reached without passing a ret, with a key length and a key
        # blob set up for it. A wrapper with no such call is not guarded at all.
        for i, ins in enumerate(self.ins):
            if ins.mnemonic in ("ret", "retn"):
                break
            if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == x86.X86_OP_IMM:
                self.guard_call = i
                break
        if self.guard_call is None:
            self.note = "no guard call"
            return

        self.callee = self.ins[self.guard_call].operands[0].imm
        for i in range(self.guard_call + 1, len(self.ins)):
            if self.ins[i].mnemonic in CONDITIONAL and self.ins[i].operands[0].type == x86.X86_OP_IMM:
                self.branch = i
                self.condition = self.ins[i].mnemonic
                self.taken = self.ins[i].operands[0].imm
                self.fall = self.ins[i].address + self.ins[i].size
                break
            if self.ins[i].mnemonic in ("ret", "retn"):
                break
        # Skipping the work takes a branch, so a wrapper that answers the call's result straight
        # into its return value is forwarding, not guarding.
        if self.branch is None:
            self.guard_call = None
            self.note = "the call's result is returned, nothing branches on it"
            return

    @staticmethod
    def body(md, pe, rva, end):
        o = pe.off(rva)
        return list(md.disasm(pe.b[o:o + (end - rva)], rva)) if o is not None else []

    def side(self, md, pe, start):
        """A side of the guard branch, up to where it leaves the wrapper."""
        out = []
        for ins in self.body(md, pe, start, self.end):
            out.append(ins)
            if ins.mnemonic in ("ret", "retn", "jmp"):
                break
        return out

    def leaves_to(self, md, pe, start):
        return {ins.operands[0].imm
                for ins in self.side(md, pe, start)
                if ins.mnemonic in ("jmp", "call") and ins.operands and ins.operands[0].type == x86.X86_OP_IMM}

    def does_work(self, md, pe, start, poison):
        """Whether a side runs the API's work rather than tearing the frame down and bailing."""
        for ins in self.side(md, pe, start):
            if ins.mnemonic in ("jmp", "call") and ins.operands and ins.operands[0].type == x86.X86_OP_IMM:
                return ins.operands[0].imm not in poison
            if not teardown(ins):
                return True
        return False

    def build_prologue(self, pe):
        """The wrapper's own frame setup, with everything the guard needs left out."""
        out = bytearray()
        self.dropped = set()
        for ins in self.ins[:self.guard_call]:
            if ins.mnemonic in CONDITIONAL or ins.mnemonic in ("jmp", "call"):
                continue
            written = set(ins.regs_access()[1])
            if written and not written <= KEPT:
                self.dropped |= {root(r) for r in written}
                continue
            o = pe.off(ins.address)
            out += pe.b[o:o + ins.size]
        self.prologue = bytes(out)
        self.code = self.prologue
        return len(self.prologue) <= MAX_PROLOGUE

    def build_tailcall(self, md, pe, poison):
        """Reduces the wrapper to the tail call a stock export is, when the arguments allow it.

        The wrapper saves its arguments, checks the key, puts them back and reaches the body. Simulated
        from entry, most of that cancels out and the body is left being called with the arguments it
        was given, so the thunk needs no frame of its own and becomes one jump. The ones that set a
        constant, an argument the export's own signature does not carry, keep that one instruction.
        """
        stream = [i for i in self.ins[:self.guard_call] if i.mnemonic not in CONDITIONAL]
        side = self.side(md, pe, self.success)
        at = next((i for i, ins in enumerate(side) if ins.mnemonic in ("call", "jmp")), None)
        if at is None:
            return False
        stream += side[:at]
        transfer = side[at]
        if not transfer.operands or transfer.operands[0].type != x86.X86_OP_IMM:
            return False
        body = transfer.operands[0].imm
        if body in poison:
            return False

        # A call is only a tail call when nothing but the frame teardown follows it.
        if transfer.mnemonic == "call":
            rest = self.body(md, pe, transfer.address + transfer.size, self.end)
            if not rest:
                return False
            for ins in rest:
                if not teardown(ins):
                    return False
                if ins.mnemonic in ("ret", "retn"):
                    break
            else:
                return False

        state, stack, rsp, setters = {}, {}, 0, {}
        for ins in stream:
            if not self.step(ins, state, stack, setters, lambda: rsp):
                return False
            rsp += self.rsp_delta(ins)
            if rsp > 0:
                return False

        code = bytearray()
        for reg in (x86.X86_REG_RCX, x86.X86_REG_RDX, x86.X86_REG_R8, x86.X86_REG_R9):
            held = state.get(reg, ("entry", reg))
            if held == ("entry", reg):
                continue
            if held is None or held[0] != "imm" or reg not in setters:
                return False
            o = pe.off(setters[reg].address)
            code += pe.b[o:o + setters[reg].size]

        self.code = bytes(code)
        self.target = body
        self.direct = True
        self.tailcall = True
        return True

    @staticmethod
    def rsp_delta(ins):
        if ins.mnemonic == "push":
            return -8
        if ins.mnemonic == "pop":
            return 8
        dst = ins.operands[0] if ins.operands else None
        if ins.mnemonic in ("sub", "add") and dst and dst.type == x86.X86_OP_REG and dst.reg == x86.X86_REG_RSP:
            imm = ins.operands[1].imm
            return -imm if ins.mnemonic == "sub" else imm
        return 0

    @staticmethod
    def step(ins, state, stack, setters, rsp):
        """Tracks where each register's value came from. False when an instruction is not modelled."""
        read, written = ins.regs_access()
        touched = {root(r) for r in written} - {x86.X86_REG_EFLAGS, x86.X86_REG_RSP}

        if ins.mnemonic in ("test", "cmp", "nop"):
            return True
        if ins.mnemonic == "push":
            stack[rsp() - 8] = state.get(root(ins.operands[0].reg), ("entry", root(ins.operands[0].reg)))
            return True
        if ins.mnemonic == "pop":
            state[root(ins.operands[0].reg)] = stack.get(rsp(), None)
            return True
        if ins.mnemonic in ("sub", "add") and ins.operands[0].type == x86.X86_OP_REG \
                and ins.operands[0].reg == x86.X86_REG_RSP:
            return True
        if ins.mnemonic == "mov" and len(ins.operands) == 2:
            dst, src = ins.operands
            if dst.type == x86.X86_OP_MEM:
                if dst.mem.base != x86.X86_REG_RSP or src.type != x86.X86_OP_REG:
                    return False
                stack[rsp() + dst.mem.disp] = state.get(root(src.reg), ("entry", root(src.reg)))
                return True
            if dst.type != x86.X86_OP_REG:
                return False
            if src.type == x86.X86_OP_REG:
                state[root(dst.reg)] = state.get(root(src.reg), ("entry", root(src.reg)))
                return True
            if src.type == x86.X86_OP_IMM:
                state[root(dst.reg)] = ("imm", src.imm)
                setters[root(dst.reg)] = ins
                return True
            if src.type == x86.X86_OP_MEM and src.mem.base == x86.X86_REG_RSP:
                state[root(dst.reg)] = stack.get(rsp() + src.mem.disp, None)
                return True
            return False

        # Anything else is allowed only while it cannot reach an argument register.
        for reg in touched:
            state[reg] = None
            setters.pop(reg, None)
        return True

    def build_tail(self, md, pe, poison):
        """Inlines the success side so the thunk ends in a near jump to the API's real body.

        A stock export is one jump to its body, and Il2CppInterop resolves several of its hooks by
        reading that one jump out of the export. The success side is the same jump plus the moves
        that set up its arguments, so carrying both over keeps the thunk readable that way.
        """
        self.target = self.success
        self.direct = False
        side = self.side(md, pe, self.success)
        if not side:
            return
        last = side[-1]
        if last.mnemonic != "jmp" or not last.operands or last.operands[0].type != x86.X86_OP_IMM:
            return
        if last.operands[0].imm in poison:
            return
        for ins in side[:-1]:
            if any(o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP for o in ins.operands):
                self.note = "the success side reads rip relative data"
                return
        o = pe.off(self.success)
        self.code = self.prologue + pe.b[o:o + (last.address - self.success)]
        self.target = last.operands[0].imm
        self.direct = True

    def reads_dropped(self, md, pe):
        """Registers the success path wants that the thunk declined to set.

        The guard's own setup is left out of the prologue, which is right when the work reads its
        arguments back from the frame and wrong if any of it was the real call's own shuffling. The
        answer is in the window between the success label and where the work is reached.
        """
        settled = set()
        for ins in self.body(md, pe, self.success, self.end):
            read, written = ins.regs_access()
            for r in read:
                if root(r) in self.dropped and root(r) not in settled:
                    return {root(r)}
            # A call or a tail jump has had every argument it takes by now, and clobbers the
            # volatile registers itself, so nothing past it can be waiting on the prologue.
            if ins.mnemonic in ("call", "jmp", "ret", "retn"):
                break
            settled |= {root(r) for r in written}
        return set()


def resolve(md, pe, wrappers):
    """Decides the success side of every wrapper from the comparator's own meaning.

    A key guard is a memcmp against a blob, which answers zero when the key is right. A token guard
    is a hash of a per API secret, which answers true when the token is right. Either way the branch
    condition says which side that is. Where a side gives itself away, by tearing the frame down
    and leaving to a helper several wrappers share, the two answers are checked against each other.
    """
    counts = {}
    for w in wrappers:
        for start in (w.taken, w.fall):
            for target in w.leaves_to(md, pe, start):
                counts[target] = counts.get(target, 0) + 1
    poison = {t for t, n in counts.items() if n >= 2}

    disagreed = []
    for w in wrappers:
        nonzero = w.taken if w.condition in NONZERO_TAKEN else w.fall
        zero = w.fall if w.condition in NONZERO_TAKEN else w.taken
        w.success = nonzero if w.kind == "token" else zero
        w.failure = zero if w.success == nonzero else nonzero

        taken = w.does_work(md, pe, w.taken, poison)
        fall = w.does_work(md, pe, w.fall, poison)
        if taken != fall:
            shown = w.taken if taken else w.fall
            if shown != w.success:
                disagreed.append(w)

    # Now that each failure side is known, the helpers that return poison are simply what those
    # leave to. Counting callers cannot tell them apart from a body two exports share.
    failure = set()
    for w in wrappers:
        failure |= w.leaves_to(md, pe, w.failure)
    return failure, disagreed


def emit(src, entries, thunks, mapname):
    api_h = [
        "// The il2cpp API names 1.3.5 no longer exports, with the addresses tools/exportmap recovered.",
        "#pragma once",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace exports {",
        "",
        "struct Entry {",
        "    const char* name;",
        "    uint32_t    rva;",
        "    bool        guarded;",
        "};",
        "",
        "extern const Entry  kTable[];",
        "extern const size_t kCount;",
        "",
        "}",
        "",
    ]
    api = [
        "// Generated from tools/exportmap/%s by tools/guardscan. 1.3.5 randomised every export" % mapname,
        "// name, so a P/Invoke by name finds nothing and Il2CppInterop cannot bind. The loader answers",
        "// the lookups from this table instead.",
        "//",
        "// A guarded API takes an argument its stock signature does not have and returns poison",
        "// without it. Those are served by a thunk from guards, and refused when there is none.",
        '#include "exports.h"',
        "",
        "namespace exports {",
        "",
        "const Entry kTable[] = {",
    ]
    for name, rva, guarded in entries:
        api.append('    {"%s", 0x%X, %s},' % (name, rva, "true" if guarded else "false"))
    api += ["};", "", "const size_t kCount = %d;" % len(entries), "", "}", ""]

    guards_h = [
        "// Thunks that reach a guarded API's own work without the argument its check wants.",
        "#pragma once",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace guards {",
        "",
        "struct Thunk {",
        "    const char* name;",
        "    uint32_t    target_rva;",
        "    bool        direct;",
        "    uint8_t     code[%d];" % MAX_CODE,
        "    uint32_t    code_size;",
        "};",
        "",
        "extern const Thunk  kThunks[];",
        "extern const size_t kCount;",
        "",
        "}",
        "",
    ]
    guards = [
        "// Generated from tools/exportmap/%s by tools/guardscan." % mapname,
        "//",
        "// A guarded API takes an extra argument, checks it, and returns a random value of the right",
        "// shape when the check fails, so a caller that does not know the protocol corrupts quietly.",
        "// The check is all that is in the way. The code here is the wrapper's own frame setup with",
        "// the check left out, and it runs the same work the real call does.",
        "//",
        "// A direct thunk ends in a near jump to the API's body, the one jump a stock export carries,",
        "// which is what Il2CppInterop reads out of an export to find the body to hook. The rest end",
        "// in an indirect jump to the wrapper's own success label, because their work is inlined there",
        "// and there is no body to name.",
        '#include "guards.h"',
        "",
        "namespace guards {",
        "",
        "const Thunk kThunks[] = {",
    ]
    for w in thunks:
        code = ", ".join("0x%02X" % c for c in w.code)
        guards.append('    {"%s", 0x%X, %s, {%s}, %d},' %
                      (w.name, w.target, "true" if w.direct else "false", code, len(w.code)))
    guards += ["};", "", "const size_t kCount = %d;" % len(thunks), "", "}", ""]

    for leaf, lines in (("exports.h", api_h), ("exports.cpp", api), ("guards.h", guards_h),
                        ("guards.cpp", guards)):
        (src / leaf).write_text("\n".join(lines), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("map")
    ap.add_argument("--src", default=None, help="loader src dir, default ../../src beside this tool")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    pe = Pe(args.binary)
    funcs = runtime_functions(pe)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    mapped = json.loads(Path(args.map).read_text(encoding="utf-8"))["mapped"]
    rows = sorted(((v["name"], int(v["rva"], 16), v["guard"]) for v in mapped.values()),
                  key=lambda r: r[0])

    wrappers = []
    for name, rva, flagged in rows:
        if not flagged:
            continue
        wrappers.append(Wrapper(md, pe, funcs, name, rva, flagged))

    real = [w for w in wrappers if w.guard_call is not None]
    unguarded = {w.name: w.note for w in wrappers if w.guard_call is None}
    poison, disagreed = resolve(md, pe, real)

    thunks, refused = [], []
    for w in sorted(real, key=lambda w: w.name):
        # The tail call form needs no frame, so it is tried before the one that copies the wrapper's.
        if w.build_tailcall(md, pe, poison):
            thunks.append(w)
            continue
        if not w.build_prologue(pe):
            w.note = "prologue %d bytes" % len(w.prologue)
            refused.append(w)
            continue
        wants = w.reads_dropped(md, pe)
        if wants:
            w.note = "the work reads %s, which the prologue leaves out" % \
                     ", ".join(md.reg_name(r) for r in sorted(wants))
            refused.append(w)
            continue
        w.build_tail(md, pe, poison)
        if len(w.code) > MAX_CODE:
            w.note = "thunk body %d bytes" % len(w.code)
            refused.append(w)
            continue
        thunks.append(w)

    entries = [(name, rva, bool(flagged) and name not in unguarded) for name, rva, flagged in rows]

    print("%d exports, %d flagged guarded, %d of those guard nothing" %
          (len(rows), len(wrappers), len(unguarded)))
    print("%d comparators: %s" % (len({w.callee for w in real}),
                                  ", ".join("0x%X" % c for c in sorted({w.callee for w in real}))))
    print("%d poison helpers: %s" % (len(poison), ", ".join("0x%X" % t for t in sorted(poison))))
    print("%d thunks, %d of them a near jump to the API's body (%d with no frame at all), %d refused, "
          "%d disagree with the side that gives itself away" %
          (len(thunks), sum(1 for w in thunks if w.direct), sum(1 for w in thunks if w.tailcall),
           len(refused), len(disagreed)))
    for w in refused:
        print("  REFUSED %-44s 0x%06X  %s" % (w.name, w.rva, w.note))
    for w in disagreed:
        print("  DISAGREES %-42s 0x%06X  %s says 0x%X, the shape says otherwise" %
              (w.name, w.rva, w.kind, w.success))
    for name, note in sorted(unguarded.items()):
        print("  not guarded  %-44s %s" % (name, note))

    if args.dry_run:
        return 0

    src = Path(args.src) if args.src else Path(__file__).resolve().parent.parent.parent / "src"
    emit(src, entries, thunks, Path(args.map).name)
    print("wrote exports (%d entries, %d guarded) and guards (%d thunks) into %s" %
          (len(entries), sum(1 for e in entries if e[2]), len(thunks), src))
    return 0


if __name__ == "__main__":
    sys.exit(main())
