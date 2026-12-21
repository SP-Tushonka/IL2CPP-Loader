"""Reads the icall tables of a player and the names the game's own code gives away"""
import bisect, re, struct
from collections import Counter, defaultdict
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ALIAS = re.compile(r'\{"([^"]+)", "([A-Za-z0-9]+)"\},')
STAMP = re.compile(r"kIcallSolvedStamp = 0x([0-9A-Fa-f]+)")
NAME = re.compile(r"[A-Za-z0-9]{16,}")
LEA_RIP = rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]"

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


class Player:
    def __init__(self, path):
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]])
        self.img = pe.get_memory_mapped_image()
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.stamp = pe.FILE_HEADER.TimeDateStamp
        text = next(s for s in pe.sections if s.Name.startswith(b".text"))
        self.tlo, self.thi = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
        self.code = bytes(self.img[self.tlo:self.thi])
        self.funcs = sorted((e.struct.BeginAddress, e.struct.EndAddress) for e in pe.DIRECTORY_ENTRY_EXCEPTION)
        self.starts = [f[0] for f in self.funcs]

    def cstr(self, rva):
        end = self.img.find(b"\0", rva)
        return self.img[rva:end].decode("latin-1")

    def qword(self, rva):
        return struct.unpack_from("<Q", self.img, rva)[0]

    def name_at(self, rva):
        target = self.qword(rva) - self.base
        return self.cstr(target) if 0 < target < len(self.img) else ""

    def containing(self, rva):
        i = bisect.bisect_right(self.starts, rva) - 1
        if i >= 0 and self.funcs[i][0] <= rva < self.funcs[i][1]:
            return self.funcs[i]
        return None

    def tables(self):
        """The name and function tables of every registration loop in the client's player"""
        loops = defaultdict(list)
        # A loop loads the name into rcx and the function into rdx from two tables right before its call
        for m in re.finditer(rb"(?:[\x48-\x4f]\x8b[\x8c\x94].{5}){2}\xe8(....)", self.code, re.S):
            at = self.tlo + m.end() - 5
            loops[at + 5 + struct.unpack("<i", m.group(1))[0]].append(at)
        best = []
        for sites in loops.values():
            tables = [t for t in (self.loop_table(at) for at in sites) if t]
            if sum(len(n) for n, _ in tables) > sum(len(n) for n, _ in best):
                best = tables
        return best

    def rip_refs(self, target, pattern):
        for m in re.finditer(pattern, self.code):
            end = m.end() + 4
            if end <= len(self.code) and self.tlo + end + struct.unpack_from("<i", self.code, m.end())[0] == target:
                yield self.tlo + m.start(), end - m.start()

    def stock_registrations(self):
        """(real name, function, table) for every icall a stock player registers"""
        at = self.img.find(b"il2cpp_add_internal_call\0")
        slots = set()
        for lea, _ in self.rip_refs(at, LEA_RIP):
            for ins in md.disasm(bytes(self.img[lea:lea + 0x30]), lea):
                if (ins.mnemonic == "mov" and ins.operands[0].type == X86_OP_MEM
                        and ins.operands[0].mem.base == X86_REG_RIP and ins.op_str.endswith("rax")):
                    slots.add(ins.address + ins.size + ins.operands[0].mem.disp)
        # Calls and jumps through the slot, plus calls to the thunks that jump through it
        sites, thunks = [], set()
        for slot in slots:
            sites += [at for at, _ in self.rip_refs(slot, rb"\xff\x15")]
            for at, _ in self.rip_refs(slot, rb"\xff\x25"):
                sites.append(at)
                found = self.containing(at)
                thunks.add(found[0] if found else at)
        for m in re.finditer(rb"[\xe8\xe9]", self.code):
            if self.tlo + m.start() + 5 + struct.unpack_from("<i", self.code, m.start() + 1)[0] in thunks:
                sites.append(self.tlo + m.start())

        out, seen = [], set()
        for site in sites:
            name, func = self.traced(site, "rcx"), self.traced(site, "rdx")
            if not name or not func or name[0] != func[0]:
                continue
            if name[0] == "single":
                text = self.cstr(name[1])
                if self.tlo <= func[1] < self.thi and re.fullmatch(r"[\w.:/<>`,]+", text):
                    out.append((text, func[1], site))
                continue
            if name[1] in seen:
                continue
            seen.add(name[1])
            k = 0
            while True:
                n = self.qword(name[1] + 8 * k) - self.base
                f = self.qword(func[1] + 8 * k) - self.base
                if not 0 < n < len(self.img) or not self.tlo <= f < self.thi:
                    break
                text = self.cstr(n)
                if not re.fullmatch(r"[\w.:/<>`,]+", text):
                    break
                out.append((text, f, name[1]))
                k += 1
        return out

    def traced(self, site, reg):
        # Where the register came from before the call, a single address or an indexed table.
        # Reading from the function's start keeps the instructions aligned
        found = self.containing(site)
        start = found[0] if found and site - found[0] < 0x400 else site - 0x90
        for ins in reversed(list(md.disasm(bytes(self.img[start:site]), start))):
            if ins.mnemonic not in ("mov", "lea") or len(ins.operands) != 2 or ins.operands[0].type == X86_OP_MEM:
                continue
            if ins.reg_name(ins.operands[0].reg) != reg:
                continue
            src = ins.operands[1]
            if src.type != X86_OP_MEM:
                if src.type == X86_OP_IMM:
                    return None
                reg = ins.reg_name(src.reg)
                continue
            if src.mem.base == X86_REG_RIP and ins.mnemonic == "lea":
                return "single", ins.address + ins.size + src.mem.disp
            if ins.mnemonic == "mov" and src.mem.index and src.mem.disp > 0x1000:
                return "array", src.mem.disp
            return None
        return None

    def loop_table(self, call):
        # A loop loads rcx and rdx from two parallel tables, calls the registration and compares the index
        found = self.containing(call)
        if not found or found[0] > call - 0x10:
            return None
        names = funcs = size = None
        for ins in md.disasm(bytes(self.img[found[0]:call + 0x30]), found[0]):
            if ins.address < call and ins.mnemonic == "mov":
                m = re.fullmatch(r"(rcx|rdx), qword ptr \[\w+ \+ \w+ \+ (0x[0-9a-f]+)\]", ins.op_str)
                if m and m.group(1) == "rcx":
                    names = int(m.group(2), 16)
                elif m:
                    funcs = int(m.group(2), 16)
            if ins.address > call and ins.mnemonic == "cmp" and re.fullmatch(r"\w+, 0x[0-9a-f]+", ins.op_str):
                size = int(ins.op_str.split(", ")[1], 16)
                break
        if not (names and funcs and size and size % 8 == 0):
            return None
        count = size // 8
        table_names = [self.name_at(names + 8 * k) for k in range(count)]
        table_funcs = [self.qword(funcs + 8 * k) - self.base for k in range(count)]
        if not all(NAME.fullmatch(n) for n in table_names) or not all(self.tlo <= f < self.thi for f in table_funcs):
            return None
        return table_names, table_funcs


def stem(method):
    """A method name without what Unity adds between a property and the extern behind it, and whether it sets"""
    method = re.sub(r"_Injected$", "", method.rsplit(".", 1)[-1])
    sets = bool(re.match(r"set_|Set(?=[A-Z])", method))
    method = re.sub(r"^(get_|set_|Get(?=[A-Z])|Set(?=[A-Z])|Internal_?)", "", method)
    return sets, re.sub(r"(Internal|Impl|Native)$", "", method).lower()


def same_method(real, owner):
    """Whether a managed method of the game is the one a stock icall belongs to"""
    typ, _, method = owner.partition("$$")
    real_type, real_method = real.split("::")
    if not method or real_type.split(".")[-1].replace("/", ".") != typ:
        return False
    return method == real_method or stem(method) == stem(real_method)


def wrapper_names(assembly, names_tsv, stock_reals, registered):
    """Random name to real name, read from the game's own compiled icall wrappers, and every method that uses a name"""
    # names.tsv spells a type without its namespace and a nested type with a dot
    by_short = defaultdict(list)
    for real in stock_reals:
        typ, method = real.split("::")
        by_short[typ.split(".")[-1].replace("/", ".") + "::" + method].append(real)
    methods = {}
    for line in open(names_tsv, encoding="utf-8"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) >= 3 and parts[1] == "m":
            methods.setdefault(int(parts[0], 16), parts[2])
    starts = sorted(methods)
    pe = pefile.PE(assembly, fast_load=True)
    img = pe.get_memory_mapped_image()
    sites = []
    for section in pe.sections:
        if not section.Characteristics & 0x20000000:
            continue
        data = img[section.VirtualAddress:section.VirtualAddress + section.Misc_VirtualSize]
        # Each wrapper loads its icall's random name into rcx and calls the resolver
        for m in re.finditer(rb"\x48\x8d\x0d(....)\xe8(....)", data, re.S):
            at = section.VirtualAddress + m.start()
            target = at + 7 + struct.unpack("<i", m.group(1))[0]
            call = at + 12 + struct.unpack("<i", m.group(2))[0]
            sites.append((at, img[target:img.find(b"\0", target)], call))
    resolver = Counter(c for _, text, c in sites if re.fullmatch(rb"[A-Za-z0-9]{16,}", text or b"-")).most_common(1)[0][0]
    found = defaultdict(set)
    for at, text, call in sites:
        if call != resolver:
            continue
        owner = methods[starts[bisect.bisect_right(starts, at) - 1]]
        if "$$" in owner and "<" not in owner:
            found["::".join(owner.split("$$", 1))].add(text.decode())
    out = {}
    for short, texts in found.items():
        reals = by_short.get(short, [])
        # A method named differently from its icall shows as a length mismatch and is left out
        if len(texts) == 1 and len(reals) == 1 and len(next(iter(texts))) == len(reals[0]):
            out[next(iter(texts))] = reals[0]
    # A wrapper the compiler inlined has no body of its own. Its name is in the methods that call it
    name_at = {m.start(): m.group().decode() for m in re.finditer(rb"[A-Za-z0-9]{16,}", img) if m.group().decode() in registered}
    users = defaultdict(set)
    for section in pe.sections:
        if not section.Characteristics & 0x20000000:
            continue
        data = img[section.VirtualAddress:section.VirtualAddress + section.Misc_VirtualSize]
        for m in re.finditer(LEA_RIP + rb"(....)", data, re.S):
            at = section.VirtualAddress + m.start()
            name = name_at.get(at + 7 + struct.unpack("<i", m.group(1))[0])
            if name:
                users[name].add(methods[starts[bisect.bisect_right(starts, at) - 1]])
    return out, users


def game_names(assembly, names_tsv, tables, functions, groups):
    """(every random name the game gives away with its real one, those of them the proxy cannot read at run time)"""
    registered = {name for names, _ in tables for name in names}
    known, users = wrapper_names(assembly, names_tsv, functions, registered)
    known, inlined = {name: real for name, real in known.items() if name in registered}, {}
    group_of = {real: group for group, reals in groups.items() for real in reals}
    for names, _ in tables:
        voted = {group_of.get(known[name]) for name in names if name in known} - {None}
        reals = [real for group in voted for real in groups[group]]
        for name in names:
            if name in known or name not in users:
                continue
            taken = set(known.values())
            # The name belongs to the one stock icall of its length that a method using it is the property of
            picks = {real for real in reals if len(real) == len(name) and real not in taken
                     and any(same_method(real, owner) for owner in users[name])}
            if len(picks) == 1:
                known[name] = inlined[name] = picks.pop()
    return known, inlined


def read_solved(path, stamp):
    """The names of a table the loader uses, or none when it was made for another player"""
    text = Path(path).read_text(encoding="utf-8")
    if int(STAMP.search(text).group(1), 16) != stamp:
        return {}
    return dict(ALIAS.findall(text))


def write_solved(path, stamp, names):
    lines = "\n".join(f'\t{{"{real}", "{name}"}},' for real, name in sorted(names.items()))
    Path(path).write_text(
        "#pragma once\n#include \"build_profile.h\"\n\n"
        "// Generated by tools/icallnames/icallnames.py solve. The stamp is the UnityPlayer it was solved for.\n"
        "namespace loader {\n"
        f"constexpr uint32_t kIcallSolvedStamp = 0x{stamp:08X};\n"
        f"constexpr IcallAlias kIcallSolved[] = {{\n{lines}\n}};\n}} // namespace loader\n",
        encoding="utf-8")
