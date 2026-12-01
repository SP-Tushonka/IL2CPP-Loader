"""Names the engine icalls the game never calls.

The client's UnityPlayer registers engine icalls under random names that change every build. A name
is a random string as long as the real one, so nothing but its length ties it to the icall. Methods
the game compiled are named by their wrappers in GameAssembly. The rest are named here.

solve works a build out from scratch. An unnamed entry gets a stock name when it has that name's
length, is registered from the same table, and sits between the same named neighbours in the code.
save and match carry the hand matched kIcallAliases forward by fingerprint instead.

locate lists the entries one stock icall could be, for matching it by hand. names writes every name
the loader can answer, which tools/icallreach checks a mod's calls against.

With --decompiled, solve checks each candidate against the stock function's decompiled code, which
names far more entries. The two files come from idaexport.py, run in IDA on each player over the
list that functions writes. The two ways of solving name different entries, so merge joins their
tables and leaves out whatever they disagree on.

differ takes the result of a Diaphora diff of the client against the stock player and keeps the
matches that land on a stock icall of the entry's name length, or on a function only one such
icall calls.

usage: icallalias.py solve <UnityPlayer.dll> <stock UnityPlayer.dll> <decrypted GameAssembly.dll> <names.tsv>
                           [--profile build_profile.h] [-o icall_solved.h] [--holdout]
                           [--decompiled <client export.json> <stock export.json>]
       icallalias.py functions <UnityPlayer.dll> [--stock] -o <functions.json>
       icallalias.py merge <icall_solved.h> <icall_solved.h>... [--profile build_profile.h] -o <icall_solved.h>
       icallalias.py carry <UnityPlayer.dll> <icall_solved.h> <other UnityPlayer.dll> <other icall_solved.h> -o <carried.h>
       icallalias.py differ <the four solve inputs> [--profile build_profile.h] --decompiled <client export.json>
                            <stock export.json> --results <client_vs_stock.diaphora> -o <icall_differ.h>
       icallalias.py verify <UnityPlayer.dll> <icall_solved.h> <other UnityPlayer.dll> <other icall_solved.h> [--write]
       icallalias.py locate <the four solve inputs> [--profile build_profile.h] <icall name>...
       icallalias.py names <the four solve inputs> [--profile build_profile.h] [--solved icall_solved.h] [-o names.txt]
       icallalias.py save <UnityPlayer.dll> <build_profile.h> [-o fingerprints.json]
       icallalias.py match <UnityPlayer.dll> <fingerprints.json> [--write build_profile.h]
"""
import argparse, bisect, json, math, re, sqlite3, struct, sys
from collections import Counter, defaultdict
from difflib import SequenceMatcher
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ALIAS = re.compile(r'\{"([^"]+)", "([A-Za-z0-9]+)"\},')
STAMP = re.compile(r"kIcallSolvedStamp = 0x([0-9A-Fa-f]+)")
BLOCK = re.compile(r'(constexpr IcallAlias kIcallAliases\[\] = \{\n)(.*?)(\n\};)', re.S)
NAME = re.compile(r'[A-Za-z0-9]{16,}')
LEA_RIP = rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]"
MIN_SCORE = 0.75
MIN_MARGIN = 0.1
EXACT = 0.999
# Functions of one bindings file sit within this many bytes of each other in both players
MAX_SPAN = 0x3000
MIN_CODE = 0.35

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
        self.cache = {}
        self.hubs = set()
        # Names the game's code gives without a wrapper of their own, which the proxy cannot read at run time
        self.inlined = {}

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

    def tokens(self, rva, depth=2):
        """Position free instructions of a function, with the helpers it calls written out in place"""
        key = (rva, depth)
        if key in self.cache:
            return self.cache[key]
        found = self.containing(rva)
        start, end = found if found and found[0] == rva else (rva, rva + 0x100)
        out = []
        for ins in md.disasm(bytes(self.img[start:min(end, start + 0x600)]), start):
            parts = [ins.mnemonic]
            for op in ins.operands:
                if op.type == X86_OP_IMM:
                    parts.append(f"#{op.imm:x}" if abs(op.imm) < 0x10000 else "#A")
                elif op.type == X86_OP_MEM:
                    parts.append("[rip]" if op.mem.base == X86_REG_RIP else f"[{op.mem.disp:x}]")
                else:
                    parts.append(ins.reg_name(op.reg) or "?")
            if ins.mnemonic in ("call", "jmp") and ins.operands and ins.operands[0].type == X86_OP_IMM:
                target = ins.operands[0].imm
                if not start <= target < end:
                    # Shared helpers such as the GUI state getter say nothing about which icall this is
                    if target in self.hubs or depth == 0:
                        out.append(f"{ins.mnemonic} helper")
                    else:
                        out.append(f"{ins.mnemonic} {{")
                        out.extend(self.tokens(target, depth - 1))
                        out.append("}")
                    if ins.mnemonic == "jmp":
                        break
                    continue
            out.append(" ".join(parts))
            if ins.mnemonic in ("ret", "int3"):
                break
        self.cache[key] = out
        return out

    def find_hubs(self, funcs, limit=6):
        self.hubs = set()
        callers = Counter()
        for func in set(funcs):
            for ins in md.disasm(bytes(self.img[func:func + 0x100]), func):
                if ins.mnemonic in ("call", "jmp") and ins.operands and ins.operands[0].type == X86_OP_IMM:
                    callers[ins.operands[0].imm] += 1
                if ins.mnemonic in ("ret", "int3"):
                    break
        self.hubs = {target for target, count in callers.items() if count >= limit}

    def tables(self):
        """The name and function tables of every registration loop in the client's player"""
        loops = defaultdict(list)
        for m in re.finditer(rb"\xe8", self.code):
            at = self.tlo + m.start()
            target = at + 5 + struct.unpack_from("<i", self.code, m.start() + 1)[0]
            loops[target].append(at)
        best = []
        for target, sites in loops.items():
            if not 4 <= len(sites) <= 400:
                continue
            tables = [t for t in (self.loop_table(at) for at in sites) if t]
            if sum(len(n) for n, _ in tables) > sum(len(n) for n, _ in best):
                best = tables
        return best

    def registrations(self):
        """Every (random name, function) pair the player registers through its table loops"""
        return [(name, func) for names, funcs in self.tables() for name, func in zip(names, funcs)]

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


def solve_names(tables, groups, stock_func, known, similarity):
    """Random name to (real name, evidence) for the unnamed entries that can only be one icall"""
    group_of = {real: group for group, reals in groups.items() for real in reals}
    claimed = set(known.values())
    stock_shared = Counter(stock_func.values())
    out = {}
    for names, funcs in tables:
        votes = Counter(group_of.get(known[n]) for n in names if n in known)
        votes.pop(None, None)
        if not votes:
            continue
        table_reals = [real for group in votes for real in groups[group]]
        pool = [real for real in table_reals if real not in claimed]
        func_of = dict(zip(names, funcs))
        shared = Counter(funcs)
        assigned = {n: known[n] for n in names if n in known}
        changed = True
        while changed:
            changed = False
            # Named entries whose function is not folded with another, in stock address order
            anchors = sorted((stock_func[real], func_of[n]) for n, real in assigned.items()
                             if real in stock_func and stock_shared[stock_func[real]] == 1 and shared[func_of[n]] == 1)
            keys = [a[0] for a in anchors]

            def window(real):
                i = bisect.bisect_left(keys, stock_func[real])
                if stock_shared[stock_func[real]] != 1 or i == 0 or i >= len(anchors):
                    return None
                low, high = anchors[i - 1][1], anchors[i][1]
                # A neighbour folded away to a distant address makes the window meaningless
                if not 0 < high - low <= MAX_SPAN or anchors[i][0] - anchors[i - 1][0] > MAX_SPAN:
                    return None
                return low, high

            taken = set(assigned.values())
            free_reals = defaultdict(list)
            for real in pool:
                if real not in taken:
                    free_reals[len(real)].append(real)
            free_names = defaultdict(list)
            for n in names:
                if n not in assigned:
                    free_names[len(n)].append(n)

            for length, reals in free_reals.items():
                entries = free_names.get(length, [])
                if not entries:
                    continue
                windows = {real: window(real) for real in reals}
                # A name with no window of its own could own any entry of its length
                loose = [real for real in reals if not windows[real]]
                fits = {real: [n for n in entries if w and shared[func_of[n]] == 1 and w[0] < func_of[n] < w[1]]
                        for real, w in windows.items()}
                for real, inside in fits.items():
                    if len(inside) != 1 or inside[0] in assigned:
                        continue
                    entry = inside[0]
                    if any(other != real and entry in others for other, others in fits.items()):
                        continue
                    evidence = "window"
                    if loose:
                        own = similarity(func_of[entry], real)
                        if own < MIN_CODE or own - max(similarity(func_of[entry], other) for other in loose) < MIN_MARGIN:
                            continue
                        evidence = "window and code"
                    assigned[entry] = real
                    out[entry] = (real, evidence)
                    changed = True

                # One name and one entry left at a length the table holds as often as stock does
                left_names = [n for n in entries if n not in assigned]
                left_reals = [real for real in reals if real not in assigned.values()]
                if (len(left_names) == 1 and len(left_reals) == 1
                        and sum(len(n) == length for n in names) == sum(len(real) == length for real in table_reals)):
                    assigned[left_names[0]] = left_reals[0]
                    out[left_names[0]] = (left_reals[0], "length")
                    changed = True
    return out


def load_build(args):
    """The client's tables, the stock names and every name the game or the hand table already gives"""
    player, stock = Player(args.player), Player(args.stock)
    tables = player.tables()
    player.find_hubs(func for _, funcs in tables for func in funcs)
    groups, stock_func = defaultdict(list), {}
    for real, func, group in stock.stock_registrations():
        groups[group].append(real)
        stock_func[real] = func
    stock.find_hubs(stock_func.values())
    registered = {n for names, _ in tables for n in names}
    known, users = wrapper_names(args.assembly, args.names, stock_func, registered)
    group_of = {real: group for group, reals in groups.items() for real in reals}
    for names, _ in tables:
        votes = Counter(group_of.get(known[n]) for n in names if n in known)
        votes.pop(None, None)
        reals = [real for group in votes for real in groups[group]]
        for name in names:
            if name in known or name not in users:
                continue
            taken = set(known.values())
            # The name belongs to the one stock icall of its length that a method using it is the property of
            picks = {real for real in reals if len(real) == len(name) and real not in taken
                     and any(same_method(real, owner) for owner in users[name])}
            if len(picks) == 1:
                known[name] = player.inlined[name] = picks.pop()
    if args.profile:
        known.update((registered_name, engine) for engine, registered_name in ALIAS.findall(Path(args.profile).read_text(encoding="utf-8")))
    print(f"player {player.stamp:08X}: {len(tables)} tables, {len(registered)} entries, "
          f"{len(registered & set(known))} named by the game or by hand, stock registers {len(stock_func)}")

    memo = {}

    def similarity(func, real):
        if (func, real) not in memo:
            memo[func, real] = score(player.tokens(func), stock.tokens(stock_func[real]))
        return memo[func, real]

    return player, tables, groups, stock_func, known, similarity


def functions(args):
    """Writes the address of every registered function, the list idaexport.py decompiles"""
    player = Player(args.player)
    if args.stock:
        found = {func for _, func, _ in player.stock_registrations()}
    else:
        found = {func for _, funcs in player.tables() for func in funcs}
    Path(args.output).write_text(json.dumps(sorted(found)), encoding="utf-8")
    print(f"wrote {len(found)} functions to {args.output}")


def write_names(args):
    """Writes every icall name the loader can answer, which is what icallreach checks a mod against"""
    _, _, _, _, known, _ = load_build(args)
    answered = set(known.values())
    if args.solved:
        answered.update(engine for engine, _ in ALIAS.findall(Path(args.solved).read_text(encoding="utf-8")))
    Path(args.output).write_text("\n".join(sorted(answered)), encoding="utf-8")
    print(f"wrote {len(answered)} names to {args.output}")


def locate(args):
    """Lists the entries a stock icall could be, for naming it by hand"""
    _, tables, groups, stock_func, known, similarity = load_build(args)
    group_of = {real: group for group, reals in groups.items() for real in reals}
    stock_shared, real_of = Counter(stock_func.values()), dict(known)
    for real in args.icalls:
        if real not in stock_func:
            print(f"\n{real}: the stock player does not register it")
            continue
        print(f"\n{real}, {len(real)} characters, stock function {stock_func[real]:#x}")
        for names_, funcs in tables:
            if group_of[real] not in {group_of.get(real_of[n]) for n in names_ if n in real_of}:
                continue
            shared = Counter(funcs)
            # Named entries of this table in stock address order, the neighbours bound where the entry can lie
            anchors = sorted((stock_func[real_of[n]], f, real_of[n]) for n, f in zip(names_, funcs)
                             if n in real_of and real_of[n] in stock_func
                             and stock_shared[stock_func[real_of[n]]] == 1 and shared[f] == 1)
            i = bisect.bisect_left([a[0] for a in anchors], stock_func[real])
            low, high = (anchors[i - 1], anchors[i]) if 0 < i < len(anchors) else (None, None)
            if low:
                print(f"  table of {len(names_)}: between {low[2]} at {low[1]:#x} and {high[2]} at {high[1]:#x}")
            rows = []
            for n, f in zip(names_, funcs):
                if n in real_of or len(n) != len(real):
                    continue
                inside = bool(low) and low[1] < f < high[1]
                rows.append((inside, similarity(f, real), f, n, shared[f]))
            rows.sort(reverse=True)
            # Everything between the neighbours, and the five closest in code from the rest of the table
            shown = [row for row in rows if row[0]] + [row for row in rows if not row[0]][:5]
            for inside, code, f, n, count in shown:
                where = "between them" if inside else "elsewhere"
                folded = f", shares its function with {count - 1} more" if count > 1 else ""
                print(f"    {n}  {f:#x}  {where}, code {code:.2f}{folded}")
            if len(rows) > len(shown):
                print(f"    and {len(rows) - len(shown)} more of that length elsewhere in the table")
            if not rows:
                print(f"  table of {len(names_)}: no unnamed entry of that length")


PSEUDO_KEPT = {"if", "else", "return", "while", "for", "do", "goto", "break", "switch", "case",
               "_BYTE", "_WORD", "_DWORD", "_QWORD", "float", "double"}
PSEUDO_VARIABLE = re.compile(r"(v|a)\d+|result")
PSEUDO_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[A-Za-z_?@$][\w?@$:~]*|0x[0-9A-Fa-f]+|\d+\.\d+|\d+|==|!=|<=|>=|&&|\|\||<<|>>|[-+*/%&|^~!<>=\[\]]')
# A function this short reads like many others, so its code alone cannot name it
DISTINCTIVE = 40
# How much better an entry has to fit a name than any other entry that could carry it
MIN_LEAD = 0.05


class Decompiled:
    """Decompiled functions from idaexport.py, reduced to what the code does"""

    def __init__(self, path, roots):
        self.entries = {int(rva): entry for rva, entry in json.loads(Path(path).read_text(encoding="utf-8")).items()}
        called = Counter(c for root in set(roots) if root in self.entries for c in set(self.entries[root]["calls"]))
        self.hubs = {c for c, count in called.items() if count >= 6}
        self.flat = {}
        self.numbers = {}

    def tokens(self, rva, depth=2, seen=None):
        """Structure and constants of a function with the helpers it calls written out after it"""
        if depth == 2 and rva in self.flat:
            return self.flat[rva]
        seen = seen if seen is not None else set()
        if rva in seen or rva not in self.entries:
            return []
        seen.add(rva)
        entry, out = self.entries[rva], []
        pseudo = entry["pseudo"] or ""
        for line in pseudo[pseudo.find("{"):].split("\n"):
            line = line.split("//")[0]
            # A declaration says how the decompiler named a variable, not what the code does
            if re.fullmatch(r"\s*[\w\s\*]+ [\w\[\]]+;\s*", line) and "=" not in line and "(" not in line:
                continue
            for token in PSEUDO_TOKEN.findall(line):
                if token.startswith('"'):
                    out.append("s" + token)
                elif token[0].isdigit():
                    try:
                        value = float(token) if "." in token else int(token, 0)
                    except ValueError:
                        continue
                    # An address inside the image says where something is, not what the code does
                    if not 0x180000000 <= value < 0x184000000:
                        out.append(f"n{value}")
                elif token in PSEUDO_KEPT:
                    out.append(token)
                elif PSEUDO_VARIABLE.fullmatch(token):
                    out.append("V")
                elif not (token[0].isalpha() or token[0] in "_?@$"):
                    out.append("o" + token)
        if depth:
            for callee in entry["calls"]:
                if callee not in self.hubs:
                    out += ["|"] + self.tokens(callee, depth - 1, seen)
        if depth == 2:
            self.flat[rva] = out
        return out

    def shape(self, rva):
        # Numbers become one token. The client lays its structs out differently, so an offset proves nothing
        plain = ["N" if t[0] == "n" else t for t in self.tokens(rva)]
        grams = Counter(zip(plain, plain[1:], plain[2:]))
        grams.update(plain)
        return grams

    def constants(self, rva):
        """The numbers a function uses that are large enough to be field offsets"""
        if rva not in self.numbers:
            found = Counter()
            for token in self.tokens(rva):
                if token[0] == "n" and token[1:].isdigit() and 8 <= int(token[1:]) <= 0x8000:
                    found[int(token[1:])] += 1
            self.numbers[rva] = found
        return self.numbers[rva]

    def arguments(self, rva, depth=0):
        """How many arguments the decompiler gave a function, read through a thunk to the function behind it"""
        entry = self.entries.get(rva)
        if not entry or not entry["pseudo"]:
            return None
        head = entry["pseudo"][:entry["pseudo"].find("{")]
        if ("attributes: thunk" in head or (entry["size"] <= 16 and len(entry["calls"]) == 1)) and depth < 3 and entry["calls"]:
            behind = self.arguments(entry["calls"][0], depth + 1)
            if behind is not None:
                return behind
        text = " ".join(line for line in head.split("\n") if not line.lstrip().startswith("//"))
        level, start, inner = 0, 0, None
        for i, ch in enumerate(text):
            if ch == "(":
                if level == 0:
                    start = i
                level += 1
            elif ch == ")":
                level -= 1
                if level == 0:
                    inner = text[start + 1:i].strip()
        if inner is None:
            return None
        count, level = (0 if inner in ("", "void") else 1), 0
        for ch in inner:
            if ch in "(<":
                level += 1
            elif ch in ")>":
                level -= 1
            elif ch == "," and level == 0:
                count += 1
        return count


def weighted_cosine(a, b, weight):
    shared = sum(a[k] * b[k] * weight[k] ** 2 for k in a if k in b)
    if not shared:
        return 0.0
    return shared / math.sqrt(sum((v * weight[k]) ** 2 for k, v in a.items()) * sum((v * weight[k]) ** 2 for k, v in b.items()))


def leftover(mine, theirs):
    """The numbers only the client's function uses and the ones only the stock function uses, each in order"""
    return sorted((mine - theirs).elements()), sorted((theirs - mine).elements())


def fits(mine, theirs, shifts):
    """Whether two functions use the same numbers once the client's shift of a class's fields is taken off"""
    ours, stocks = leftover(mine, theirs)
    return len(ours) == len(stocks) and all(a - b in shifts for a, b in zip(ours, stocks))


def solve_decompiled(tables, groups, stock_func, known, client, stock):
    """Random name to (real name, evidence, scores), each candidate checked against the decompiled stock function"""
    group_of = {real: group for group, reals in groups.items() for real in reals}
    stock_shared = Counter(stock_func.values())
    claimed_elsewhere = set(known.values())
    out = {}
    # How far the client moved the fields of a class, read off the entries that already have their name
    entry_func = {n: f for names, funcs in tables for n, f in zip(names, funcs)}
    seen_shifts, unmoved = defaultdict(Counter), Counter()
    for n, real in known.items():
        if n in entry_func and real in stock_func:
            mine, theirs = client.constants(entry_func[n]), stock.constants(stock_func[real])
            ours, stocks = leftover(mine, theirs)
            if ours and len(ours) == len(stocks):
                seen_shifts[real.split("::")[0]].update(a - b for a, b in zip(ours, stocks))
            elif mine and mine == theirs:
                unmoved[real.split("::")[0]] += 1
    shifts = {cls: {d for d, count in seen.items() if count >= 2 and count >= 0.2 * sum(seen.values())}
              for cls, seen in seen_shifts.items()}
    # Classes whose named entries all use stock's own numbers, so the client left their fields where they were
    still = {cls for cls, count in unmoved.items() if count >= 3 and not seen_shifts[cls]}
    for names, funcs in tables:
        votes = Counter(group_of.get(known[n]) for n in names if n in known)
        votes.pop(None, None)
        if not votes:
            continue
        table_reals = [real for group in votes for real in groups[group]]
        func_of = dict(zip(names, funcs))
        shared = Counter(funcs)
        by_length = defaultdict(list)
        for real in table_reals:
            by_length[len(real)].append(real)
        client_lengths, stock_lengths = Counter(map(len, names)), Counter(map(len, table_reals))

        shapes = {f: client.shape(f) for f in set(funcs)}
        stock_shapes = {real: stock.shape(stock_func[real]) for real in table_reals}
        seen = Counter(k for bag in list(shapes.values()) + list(stock_shapes.values()) for k in bag)
        total = len(shapes) + len(stock_shapes)
        weight = defaultdict(lambda: 1.0, {k: math.log(total / count) + 0.05 for k, count in seen.items()})
        scores = {}

        def agreement(func, real):
            if (func, real) not in scores:
                scores[func, real] = weighted_cosine(shapes[func], stock_shapes[real], weight)
            return scores[func, real]

        assigned = {n: known[n] for n in names if n in known}
        folded, stock_folded = defaultdict(list), defaultdict(list)
        for n in names:
            if shared[func_of[n]] > 1:
                folded[func_of[n]].append(n)
        for real in table_reals:
            if stock_shared[stock_func[real]] > 1:
                stock_folded[stock_func[real]].append(real)
        # The name lengths of a group, which tell one group from another without any member being named
        lengths_of = Counter(tuple(sorted(map(len, members))) for members in folded.values())
        stock_groups = defaultdict(list)
        for stock_function, reals in stock_folded.items():
            stock_groups[tuple(sorted(map(len, reals)))].append(stock_function)

        def assign(name, real, evidence, measured):
            assigned[name] = real
            out[name] = (real, evidence, measured)

        changed = True
        while changed:
            changed = False
            taken = set(assigned.values())
            free_reals = [real for real in table_reals if real not in taken and real not in claimed_elsewhere]
            # Named entries whose function is not folded with another, by the client's address
            anchors = sorted((func_of[n], stock_func[real]) for n, real in assigned.items()
                             if real in stock_func and stock_shared[stock_func[real]] == 1 and shared[func_of[n]] == 1)
            keys = [a[0] for a in anchors]
            named_at = sorted((func_of[n], real.split("::")[0]) for n, real in assigned.items())
            named_keys = [f for f, _ in named_at]
            numbers = Counter((len(n), client.arguments(func_of[n]), frozenset(client.constants(func_of[n]).items()))
                              for n in names if n not in assigned)

            # A gap between two named neighbours holds the same icalls in the same order in both players.
            # It is only filled when the lengths of its names line up one for one
            for (low, stock_low), (high, stock_high) in zip(anchors, anchors[1:]):
                if not (stock_low < stock_high and high - low <= MAX_SPAN and stock_high - stock_low <= MAX_SPAN):
                    continue
                entries = sorted((func_of[n], n) for n in names
                                 if n not in assigned and shared[func_of[n]] == 1 and low < func_of[n] < high)
                reals = sorted((stock_func[r], r) for r in free_reals
                               if r not in taken and stock_shared[stock_func[r]] == 1 and stock_low < stock_func[r] < stock_high)
                if not entries or [len(n) for _, n in entries] != [len(r) for _, r in reals]:
                    continue
                pairs = [(n, r, agreement(f, r)) for (f, n), (_, r) in zip(entries, reals)]
                # One entry alone could be a stranger the linker moved in, so its code has to agree as well
                floor = 0.6 if len(pairs) == 1 else 0.2
                if any(score < floor for _, _, score in pairs):
                    continue
                for n, r, score in pairs:
                    assign(n, r, "alone in its gap, code agrees" if len(pairs) == 1 else "same place in its gap as in stock",
                           {"structure": round(score, 3), "gap": len(pairs)})
                    taken.add(r)
                changed = True

            # Entries that share one function carry the names stock gives to one function as well.
            # Whichever way they pair up inside such a group, each name runs the same code
            for func, members in folded.items():
                behind = {stock_func[known[n]] for n in members if n in known and known[n] in stock_func}
                lengths = tuple(sorted(map(len, members)))
                if len(behind) == 1:
                    reals, evidence = stock_folded.get(behind.pop(), []), "shares its function with a named entry"
                elif not behind and lengths_of[lengths] == 1 and len(stock_groups[lengths]) == 1:
                    reals, evidence = stock_folded[stock_groups[lengths][0]], "its group of shared names matches one stock group only"
                else:
                    continue
                if lengths != tuple(sorted(map(len, reals))):
                    continue
                free = sorted((n for n in members if n not in assigned), key=len)
                wanted = sorted((r for r in reals if r not in taken and r not in claimed_elsewhere), key=len)
                if not free or [len(n) for n in free] != [len(r) for r in wanted]:
                    continue
                for n, r in zip(free, wanted):
                    assign(n, r, evidence, {"group": len(members)})
                    taken.add(r)
                changed = True

            free_of_length = Counter(len(n) for n in names if n not in assigned)
            for name in names:
                if name in assigned:
                    continue
                func, length = func_of[name], len(name)
                pool = [real for real in by_length[length] if real not in taken and real not in claimed_elsewhere]
                if not pool:
                    continue
                size = len(client.tokens(func))
                if len(pool) == 1 and free_of_length[length] == 1 and client_lengths[length] == stock_lengths[length]:
                    # The table holds as many names of this length as stock's, so the last one is the entry's
                    assign(name, pool[0], "last name of that length in its table", {"size": size})
                else:
                    position = False
                    i = bisect.bisect_left(keys, func)
                    if shared[func] == 1 and 0 < i < len(anchors):
                        (low, stock_low), (high, stock_high) = anchors[i - 1], anchors[i]
                        if stock_low < stock_high and high - low <= MAX_SPAN and stock_high - stock_low <= MAX_SPAN:
                            inside = [real for real in pool if stock_low < stock_func[real] < stock_high]
                            if inside:
                                pool, position = inside, True
                    ranked = sorted(((agreement(func, real), real) for real in pool), reverse=True)
                    top, real = ranked[0]
                    margin = top - ranked[1][0] if len(ranked) > 1 else 1.0
                    rivals = [func_of[n] for n in names
                              if n != name and n not in assigned and len(n) == length and shared[func_of[n]] == 1
                              and (not position or low < func_of[n] < high)]
                    paired = None
                    if position and len(rivals) + 1 == len(pool) == len({stock_func[r] for r in pool}):
                        # As many entries as names of this length lie between the neighbours, so they pair up in order
                        paired = sorted(pool, key=stock_func.get)[sorted(rivals + [func]).index(func)]
                    takes = client.arguments(func)
                    # Twins that differ by a field offset tie here, because the client lays its structs out differently
                    if position:
                        # A single candidate could be a stranger the linker moved in between these neighbours
                        by_code = size >= DISTINCTIVE and top >= (0.65 if len(ranked) == 1 else 0.6) and margin >= 0.2
                    else:
                        # With nothing but code to go on, among every name of that length in the table
                        by_code = size >= 100 and top >= 0.85 and margin >= 0.2
                    if by_code:
                        # A getter and its setter look alike, so the name goes to whichever entry fits it best
                        lead = top - max((agreement(f, real) for f in rivals), default=0.0)
                        by_code = lead > MIN_LEAD and paired in (None, real)
                    if by_code:
                        assign(name, real, "code picks it" + (" among its neighbours" if position else ""),
                               {"structure": round(top, 3), "margin": round(margin, 3), "size": size,
                                "candidates": len(ranked), "lead": round(lead, 3)})
                    elif paired is not None and takes is not None and takes == stock.arguments(stock_func[paired]):
                        assign(name, paired, "same place among names of its length, argument counts agree",
                               {"structure": round(agreement(func, paired), 3), "arguments": takes, "peers": len(pool)})
                    else:
                        mine = client.constants(func)
                        if takes is None or not mine:
                            continue
                        # In a class the client left alone, the one entry with a name's exact numbers is that name
                        exact = [r for r in by_length[length] if r not in taken and r not in claimed_elsewhere
                                 and stock.arguments(stock_func[r]) == takes and stock.constants(stock_func[r]) == mine]
                        if (len(exact) == 1 and exact[0].split("::")[0] in still
                                and numbers[length, takes, frozenset(mine.items())] == 1):
                            assign(name, exact[0], "the only entry with a name's exact numbers", {"arguments": takes})
                            taken.add(exact[0])
                            free_of_length[length] -= 1
                            changed = True
                            continue
                        # The named entries on either side give the classes this one can belong to
                        i = bisect.bisect_left(named_keys, func)
                        if not 0 < i < len(named_at):
                            continue
                        classes = (named_at[i - 1][1], named_at[i][1])
                        # The class alone is not enough. Static getters of several classes lie mixed together
                        by_offset = [r for r in by_length[length]
                                     if r not in taken and r not in claimed_elsewhere and r.split("::")[0] in classes
                                     and stock.arguments(stock_func[r]) == takes and stock.constants(stock_func[r])
                                     and fits(mine, stock.constants(stock_func[r]), shifts.get(r.split("::")[0], ()))]
                        if len(by_offset) != 1:
                            continue
                        assign(name, by_offset[0], "its field offsets fit one name in the classes around it", {"arguments": takes})
                taken.add(assigned[name])
                free_of_length[length] -= 1
                changed = True
    return out


def solve(args):
    player, tables, groups, stock_func, known, similarity = load_build(args)
    registered = {n for names, _ in tables for n in names}
    if args.decompiled:
        client = Decompiled(args.decompiled[0], (f for _, funcs in tables for f in funcs))
        stock = Decompiled(args.decompiled[1], stock_func.values())
        print(f"decompiled: {len(client.entries)} client functions, {len(stock.entries)} stock functions")

        def solver(named):
            return solve_decompiled(tables, groups, stock_func, named, client, stock)
    else:
        def solver(named):
            return solve_names(tables, groups, stock_func, named, similarity)

    if args.holdout:
        # Hide a fifth of the named entries at a time and see what the solver makes of them
        named = sorted(registered & set(known))
        func_of = {n: f for names, funcs in tables for n, f in zip(names, funcs)}
        entry_of = {real: n for n, real in known.items() if n in func_of}
        right, same, wrong = 0, 0, []
        for fold in range(5):
            hidden = set(named[fold::5])
            solved = solver({n: r for n, r in known.items() if n not in hidden})
            for n in hidden & set(solved):
                if solved[n][0] == known[n]:
                    right += 1
                elif (func_of.get(entry_of.get(solved[n][0])) == func_of[n]
                      or stock_func.get(solved[n][0], 0) == stock_func.get(known[n], 1)):
                    # Two names of one function changed places, either of them still reaches that function
                    same += 1
                else:
                    wrong.append(f"{known[n]} solved as {solved[n][0]} by {solved[n][1]}")
        print(f"holdout: {right} right, {same} on another name of the same function, {len(wrong)} wrong")
        for line in wrong:
            print(f"  {line}")

    solved = solver(known)
    print(f"solved {len(solved)} names: {dict(Counter(found[1] for found in solved.values()))}")
    print(f"the game's code gives {len(player.inlined)} more without a wrapper of their own")
    pairs = [(found[0], n) for n, found in solved.items()] + [(real, n) for n, real in player.inlined.items()]
    write_solved(args.output, player.stamp, pairs)


def write_solved(path, stamp, pairs):
    lines = [f'\t{{"{real}", "{name}"}},' for real, name in sorted(pairs)]
    Path(path).write_text(
        "#pragma once\n#include \"build_profile.h\"\n\n"
        "// Generated by tools/icallalias/icallalias.py solve. The stamp is the UnityPlayer it was solved for.\n"
        "namespace loader {\n"
        f"constexpr uint32_t kIcallSolvedStamp = 0x{stamp:08X};\n"
        "constexpr IcallAlias kIcallSolved[] = {\n" + "\n".join(lines) + "\n};\n} // namespace loader\n",
        encoding="utf-8")
    print(f"wrote {path}")


def merge(args):
    """Joins tables solved for one player, leaving out whatever they disagree on"""
    texts = [Path(path).read_text(encoding="utf-8") for path in args.solved]
    trusted = [Path(path).read_text(encoding="utf-8") for path in args.trusted]
    stamps = {int(STAMP.search(text).group(1), 16) for text in texts + trusted}
    if len(stamps) != 1:
        return f"the tables are for different players: {sorted(f'{stamp:08X}' for stamp in stamps)}"
    # A name found by what the function does overrules one found by what its code looks like.
    # Two trusted tables that disagree are both left out of it
    said, said_names = defaultdict(set), defaultdict(set)
    for text in trusted:
        for real, name in ALIAS.findall(text):
            said[real].add(name)
            said_names[name].add(real)
    sure = {}
    for real, names in said.items():
        if len(names) == 1 and len(said_names[next(iter(names))]) == 1:
            sure[real] = next(iter(names))
        else:
            print(f"  left out, the trusted tables disagree on {real}")
    sure_names = {name: real for real, name in sure.items()}
    refused = {tuple(line.split("\t")) for line in Path(args.without).read_text(encoding="utf-8").splitlines()} if args.without else set()
    by_real, by_name, tables = defaultdict(set), defaultdict(set), Counter()
    overruled = set()
    for text in texts:
        for real, name in ALIAS.findall(text):
            if (real, name) in refused or sure.get(real, name) != name or sure_names.get(name, real) != real:
                overruled.add((real, name))
                continue
            by_real[real].add(name)
            by_name[name].add(real)
            tables[real] += 1
    for real, name in sorted(overruled):
        print(f"  overruled, {real} is not {name[:12]}")
    for real, name in sure.items():
        by_real[real].add(name)
        by_name[name].add(real)
        tables[real] += 1
    disputed = {real for real, names in by_real.items() if len(names) > 1}
    disputed |= {real for reals in by_name.values() if len(reals) > 1 for real in reals}
    for real in sorted(disputed):
        print(f"  left out, the tables disagree on {real}")
    if args.profile:
        # A name matched by hand stays in the hand table alone, where it is looked up first
        by_hand = dict(ALIAS.findall(Path(args.profile).read_text(encoding="utf-8")))
        for real in sorted(set(by_hand) & set(by_real)):
            if by_real[real] != {by_hand[real]}:
                print(f"  the hand table has another entry for {real}")
            disputed.add(real)
    agreed = sum(1 for real, count in tables.items() if count > 1 and real not in disputed)
    print(f"{len(by_real)} names in all, {agreed} in more than one table, {len(disputed)} left out")
    write_solved(args.output, stamps.pop(), ((real, next(iter(names))) for real, names in by_real.items() if real not in disputed))


def differ(args):
    """Names from a Diaphora diff of the client against the stock player"""
    player, tables, groups, stock_func, known, _ = load_build(args)
    client = Decompiled(args.decompiled[0], ()).entries
    stock = Decompiled(args.decompiled[1], ()).entries
    group_of = {real: group for group, reals in groups.items() for real in reals}
    reals_at = defaultdict(list)
    for real, func in stock_func.items():
        reals_at[func].append(real)
    matched = defaultdict(set)
    rows = sqlite3.connect(args.results).execute("select type, address, address2, description from results")
    for kind, address, stock_address, heuristic in rows:
        # Its neighbourhood guess goes by code order, which the client does not keep
        if kind in ("best", "partial") and heuristic != "Local affinity":
            matched[int(str(address), 16) - player.base].add(int(str(stock_address), 16) - player.base)

    def behind(func):
        """A function and whatever it is only a thunk to"""
        out, entry = [func], client.get(func)
        while entry and entry["size"] <= 16 and len(entry["calls"]) == 1 and len(out) < 4:
            out.append(entry["calls"][0])
            entry = client.get(out[-1])
        return out

    claimed, found, checked, wrong = set(known.values()), {}, Counter(), []
    for names, funcs in tables:
        votes = Counter(group_of.get(known[n]) for n in names if n in known)
        votes.pop(None, None)
        by_length = defaultdict(list)
        for group in votes:
            for real in groups[group]:
                by_length[len(real)].append(real)
        for name, func in zip(names, funcs):
            targets = {target for step in behind(func) for target in matched.get(step, ())}
            pool = by_length[len(name)]
            # The match is the stock icall itself, or a function that only one stock icall of this length calls
            for way, options in (("is the stock function", [r for r in pool if stock_func[r] in targets]),
                                 ("calls the stock function", [r for r in pool if targets & set((stock.get(stock_func[r]) or {}).get("calls", ()))])):
                if not options:
                    continue
                if len({stock_func[r] for r in options}) != 1:
                    break
                if name in known:
                    checked[way] += 1
                    if stock_func.get(known[name]) != stock_func[options[0]]:
                        wrong.append(f"{known[name]} matched as {options[0]}, {way}")
                elif len(options) == 1 and options[0] not in claimed:
                    found[name] = (options[0], way)
                break
    print(f"known names the diff also matched: {dict(checked)}, {len(wrong)} wrong")
    for line in wrong:
        print(f"  {line}")
    print(f"named {len(found)}: {dict(Counter(way for _, way in found.values()))}")
    write_solved(args.output, player.stamp, ((real, name) for name, (real, _) in found.items()))


def carry(args):
    """Names another build's table has and this one lacks, found by looking for the same function here"""
    player, other = Player(args.player), Player(args.other_player)
    solved = dict(ALIAS.findall(Path(args.solved).read_text(encoding="utf-8")))
    other_solved = dict(ALIAS.findall(Path(args.other_solved).read_text(encoding="utf-8")))
    tables, other_tables = player.tables(), other.tables()
    func, other_func = dict(player.registrations()), dict(other.registrations())
    player.find_hubs(func.values())
    other.find_hubs(other_func.values())
    names_at = defaultdict(list)
    for name, f in func.items():
        names_at[f].append(name)
    tokens = {f: player.tokens(f) for f in names_at}
    other_tokens = {f: other.tokens(f) for f in set(other_func.values())}
    table_size = {name: len(names) for names, _ in other_tables for name in names}
    used, found, checked, wrong = set(solved.values()), {}, 0, []
    for real, other_name in sorted(other_solved.items()):
        source = other_func[other_name]
        want = other_tokens[source]
        (best, f), (second, _) = ranked(want, tokens, candidates(tables, len(real), table_size[other_name]))
        # A twin in the build the name comes from would land on the same function here
        rival = ranked(want, other_tokens, candidates(other_tables, len(real), table_size[other_name]), skip=source)[0][0]
        if not (best >= EXACT and second < EXACT and rival < EXACT):
            continue
        if real in solved:
            checked += 1
            if func[solved[real]] != f:
                wrong.append(real)
            continue
        registered = sorted(n for n in names_at[f] if len(n) == len(real))
        if registered and registered[0] not in used:
            found[real] = registered[0]
    print(f"{checked} names both tables have were found again, {len(wrong)} on another function")
    for real in wrong:
        print(f"  {real}")
    print(f"carried {len(found)} names over")
    write_solved(args.output, player.stamp, found.items())


def verify(args):
    """Checks a solved table against the table solved for another build of the client"""
    player, other = Player(args.player), Player(args.other_player)
    text = Path(args.solved).read_text(encoding="utf-8")
    solved = dict(ALIAS.findall(text))
    other_solved = dict(ALIAS.findall(Path(args.other_solved).read_text(encoding="utf-8")))
    func, other_func = dict(player.registrations()), dict(other.registrations())
    player.find_hubs(func.values())
    other.find_hubs(other_func.values())
    # The same icall keeps its name length, so only entries of that length can be it
    by_length = defaultdict(set)
    for name, f in func.items():
        by_length[len(name)].add(f)

    agree, differ = 0, []
    shared = sorted(set(solved) & set(other_solved))
    for real in shared:
        want = other.tokens(other_func[other_solved[real]])
        picked = func[solved[real]]
        own = score(want, player.tokens(picked))
        best = max(score(want, player.tokens(f)) for f in by_length[len(real)])
        if own >= MIN_SCORE and own >= best:
            agree += 1
        else:
            differ.append((real, own, best))
    print(f"{len(shared)} names solved in both builds: {agree} land on the same function, {len(differ)} do not")
    for real, own, best in differ:
        print(f"  {real}: picked entry scores {own:.2f}, best entry of that length {best:.2f}")
    if args.write and differ:
        dropped = {real for real, _, _ in differ}
        kept = [line for line in text.split("\n") if not (ALIAS.search(line) and ALIAS.search(line).group(1) in dropped)]
        Path(args.solved).write_text("\n".join(kept), encoding="utf-8")
        print(f"dropped {len(dropped)} names from {args.solved}")


def score(a, b):
    if not a or not b or not 0.5 <= len(a) / len(b) <= 2:
        return 0.0
    matcher = SequenceMatcher(None, a, b, autojunk=False)
    # The quick bound is never below the real ratio, so a low one is safe to report as is
    quick = matcher.quick_ratio()
    return quick if quick < 0.6 else matcher.ratio()


def ranked(want, tokens, funcs, skip=None):
    """Best and runner up score over functions, the runner up taken from a different function"""
    scores = sorted(((score(want, tokens[func]), func) for func in funcs if func != skip), reverse=True)
    scores += [(0.0, None)] * 2
    return scores[0], scores[1]


def candidates(tables, length, table_size):
    """Functions an icall could be, by the length of its name and the size of the table it is registered from"""
    # A random name is as long as the real one, and a module's table keeps its size between builds
    same_length = {func for names, funcs in tables for name, func in zip(names, funcs) if len(name) == length}
    same_table = {func for names, funcs in tables if len(names) == table_size for func in funcs}
    return same_length & same_table or same_length


def save(args):
    player = Player(args.player)
    aliases = ALIAS.findall(Path(args.profile).read_text(encoding="utf-8"))
    tables = player.tables()
    func_of = {name: func for names, funcs in tables for name, func in zip(names, funcs)}
    table_size = {name: len(names) for names, _ in tables for name in names}
    player.find_hubs(func_of.values())
    tokens = {func: player.tokens(func) for func in set(func_of.values())}
    out = {"stamp": f"{player.stamp:08X}", "functions": {}}
    for engine, registered in aliases:
        if registered not in func_of:
            sys.exit(f"{registered} for {engine} is not registered by this player")
        own = tokens[func_of[registered]]
        # How close the nearest other function in this build comes decides whether an exact match is unique
        allowed = candidates(tables, len(engine), table_size[registered])
        (rival, _), _ = ranked(own, tokens, allowed, skip=func_of[registered])
        out["functions"][engine] = {"rival": round(rival, 3), "table": table_size[registered], "tokens": own}
    Path(args.output).write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(f"saved {len(out['functions'])} fingerprints from player {out['stamp']} to {args.output}")


def match(args):
    player = Player(args.player)
    prints = json.loads(Path(args.fingerprints).read_text(encoding="utf-8"))
    tables = player.tables()
    names_at = defaultdict(list)
    for names, funcs in tables:
        for name, func in zip(names, funcs):
            names_at[func].append(name)
    player.find_hubs(names_at)
    print(f"player {player.stamp:08X}: {sum(len(n) for n, _ in tables)} registered icalls, fingerprints from {prints['stamp']}")
    tokens = {func: player.tokens(func) for func in names_at}

    lines, missing = [], []
    for engine, fingerprint in prints["functions"].items():
        allowed = candidates(tables, len(engine), fingerprint["table"])
        (best, func), (second, _) = ranked(fingerprint["tokens"], tokens, allowed)
        clear = best >= MIN_SCORE and best - second >= MIN_MARGIN
        # Code identical to the old function, where neither build has a second copy of it
        unique = best >= EXACT and second < EXACT and fingerprint["rival"] < EXACT
        if not clear and not unique:
            missing.append(f"{engine}: best {best:.3f}, next {second:.3f}, rival in source {fingerprint['rival']:.3f}")
            continue
        # A folded function carries several names, and the icall's own is the one of its length
        registered = sorted(n for n in names_at[func] if len(n) == len(engine))[0]
        lines.append(f'\t{{"{engine}", "{registered}"}},')
        print(f"  {engine:60} {registered}  score {best:.3f}, next {second:.3f}")

    for line in missing:
        print(f"  not matched: {line}")
    if args.write:
        profile = Path(args.write)
        text = profile.read_text(encoding="utf-8")
        body = "\n".join(lines)
        profile.write_text(BLOCK.sub(lambda m: m.group(1) + body + m.group(3), text), encoding="utf-8")
        print(f"wrote {len(lines)} aliases to {profile}")
    return 1 if missing else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("save")
    s.add_argument("player")
    s.add_argument("profile")
    s.add_argument("-o", "--output", default=str(Path(__file__).with_name("fingerprints.json")))
    m = sub.add_parser("match")
    m.add_argument("player")
    m.add_argument("fingerprints", nargs="?", default=str(Path(__file__).with_name("fingerprints.json")))
    m.add_argument("--write")
    v = sub.add_parser("solve")
    v.add_argument("player")
    v.add_argument("stock")
    v.add_argument("assembly")
    v.add_argument("names")
    v.add_argument("--profile")
    v.add_argument("-o", "--output", default=str(Path(__file__).parents[2] / "dll" / "icall_solved.h"))
    v.add_argument("--holdout", action="store_true")
    v.add_argument("--decompiled", nargs=2, metavar=("CLIENT", "STOCK"))
    for command in ("names", "locate"):
        p = sub.add_parser(command)
        p.add_argument("player")
        p.add_argument("stock")
        p.add_argument("assembly")
        p.add_argument("names")
        p.add_argument("--profile")
        if command == "names":
            p.add_argument("--solved")
            p.add_argument("-o", "--output", default="icall_names.txt")
        else:
            p.add_argument("icalls", nargs="+")
    f = sub.add_parser("functions")
    f.add_argument("player")
    f.add_argument("--stock", action="store_true")
    f.add_argument("-o", "--output", required=True)
    c = sub.add_parser("verify")
    c.add_argument("player")
    c.add_argument("solved")
    c.add_argument("other_player")
    c.add_argument("other_solved")
    c.add_argument("--write", action="store_true")
    g = sub.add_parser("merge")
    g.add_argument("solved", nargs="+")
    g.add_argument("--profile")
    g.add_argument("--trusted", action="append", default=[], help="a table from icallprobe, whose names overrule the others")
    g.add_argument("--without", help="the names icallprobe's audit found wrong")
    g.add_argument("-o", "--output", required=True)
    d = sub.add_parser("differ")
    d.add_argument("player")
    d.add_argument("stock")
    d.add_argument("assembly")
    d.add_argument("names")
    d.add_argument("--profile")
    d.add_argument("--decompiled", nargs=2, metavar=("CLIENT", "STOCK"), required=True)
    d.add_argument("--results", required=True)
    d.add_argument("-o", "--output", required=True)
    k = sub.add_parser("carry")
    k.add_argument("player")
    k.add_argument("solved")
    k.add_argument("other_player")
    k.add_argument("other_solved")
    k.add_argument("-o", "--output", required=True)
    args = parser.parse_args()
    commands = {"save": save, "match": match, "solve": solve, "verify": verify, "names": write_names, "locate": locate,
                "functions": functions, "merge": merge, "differ": differ, "carry": carry}
    sys.exit(commands[args.command](args))


if __name__ == "__main__":
    main()
