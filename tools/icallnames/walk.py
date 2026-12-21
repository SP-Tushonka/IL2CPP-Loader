"""Follows the machine code of a function without running it and lists the data it uses.

("R" or "W", path, width, instruction) is an access to memory. A path starts at an argument, A0 to
A11, or at a global with its address, and goes on with the offset of every pointer it follows.
("K", bytes) is a constant from read only data, ("S", text) a text the code points to, ("I",
instruction, number) a number it compares, masks or loads and ("F", name) an import it calls.
"""
from multiprocessing import Pool

import capstone, pefile
from capstone import x86

# Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi, R8 to R15, the order they have in a Windows context
FAMILIES = [("rax", "eax", "ax", "al", "ah"), ("rcx", "ecx", "cx", "cl", "ch"), ("rdx", "edx", "dx", "dl", "dh"), ("rbx", "ebx", "bx", "bl", "bh"),
            ("rsp", "esp", "sp", "spl"), ("rbp", "ebp", "bp", "bpl"), ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil")]
FAMILIES += [(f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b") for n in range(8, 16)]
WEIGHED = {"cmp", "test", "and", "or", "xor", "bt", "bts", "btr", "shr", "shl", "sar", "rol", "ror", "imul", "add", "sub"}
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
VOLATILE = (RAX, RCX, RDX, 8, 9, 10, 11)
BUDGET, SHARE = 1600, 3
NUMBER, ADDRESS = ("#",), ("@",)
JUMPS = {getattr(x86, n) for n in dir(x86) if n.startswith("X86_INS_J")}


class Image:
    def __init__(self, path):
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[1, 13])
        self.data = pe.get_memory_mapped_image()
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.code = [(s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections if s.Characteristics & 0x20000000]
        self.constant = [(s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections if not s.Characteristics & 0xA0000000]
        self.imports = {}
        for group in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for entry in getattr(pe, group, []):
                for item in entry.imports:
                    if item.name:
                        self.imports[item.address - self.base] = item.name.decode()
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.register = {getattr(x86, "X86_REG_" + name.upper()): index for index, family in enumerate(FAMILIES) for name in family}
        self.known = {}

    def inside(self, ranges, at):
        return any(low <= at < high for low, high in ranges)

    def text(self, at):
        end = self.data.find(b"\0", at, at + 200)
        raw = bytes(self.data[at:end]) if end > at + 3 else b""
        return raw.decode("ascii") if raw and all(32 <= c < 127 for c in raw) else None

    def decode(self, at):
        """(next address, kind, details) with everything the walk needs, or None"""
        found = self.known.get(at, 0)
        if found != 0:
            return found
        ins = next(self.md.disasm(bytes(self.data[at:at + 16]), at, 1), None)
        self.known[at] = out = self.plain(ins, at) if ins is not None else None
        return out

    def plain(self, ins, at):
        after, name, ops = at + ins.size, ins.mnemonic.split()[-1], ins.operands
        reg = lambda o: self.register.get(o.reg, -1)
        def place(o):
            m = o.mem
            if m.segment not in (0, x86.X86_REG_DS, x86.X86_REG_SS):
                return ("seg",)
            if m.base == x86.X86_REG_RIP:
                return ("rip", after + m.disp)
            return ("mem", self.register.get(m.base, -1), self.register.get(m.index, -1), m.disp, m.scale)
        if name == "ret":
            return after, "ret", None
        if ins.id == x86.X86_INS_JMP:
            if ops[0].type == x86.X86_OP_IMM:
                return after, "jmp", ops[0].imm
            return after, "leave", place(ops[0]) if ops[0].type == x86.X86_OP_MEM else None
        if ins.id in JUMPS:
            return after, "jcc", ops[0].imm
        if name == "call":
            if ops[0].type == x86.X86_OP_IMM:
                return after, "call", ops[0].imm
            return after, "callptr", place(ops[0]) if ops[0].type == x86.X86_OP_MEM else ("reg", reg(ops[0]))
        if name in ("int3", "ud2", "int", "hlt"):
            return after, "stop", None
        if name == "push":
            return after, "push", reg(ops[0]) if ops[0].type == x86.X86_OP_REG else -1
        if name == "pop":
            return after, "pop", reg(ops[0]) if ops[0].type == x86.X86_OP_REG else -1
        immediate = next((o.imm & 0xFFFFFFFFFFFFFFFF for o in ops if o.type == x86.X86_OP_IMM), None)
        memory = next((o for o in ops if o.type == x86.X86_OP_MEM), None)
        if name == "lea":
            return after, "lea", (reg(ops[0]), place(ops[1]), ops[0].size)
        if name == "nop" or name.startswith("prefetch"):
            return after, "none", None
        killed = [self.register[r] for r in ins.regs_access()[1] if r in self.register]
        if memory is None:
            if name in ("mov", "movsxd") and len(ops) == 2 and ops[1].type == x86.X86_OP_REG and ops[0].size >= 4:
                return after, "copy", (reg(ops[0]), reg(ops[1]), ops[1].size == 8)
            if name == "xor" and ops[0].type == ops[1].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg:
                return after, "number", (reg(ops[0]), 0, None)
            if name in ("add", "sub") and ops[1].type == x86.X86_OP_IMM and ops[0].size == 8:
                return after, "add", (reg(ops[0]), ops[1].imm if name == "add" else -ops[1].imm)
            number = None
            if immediate and (name in WEIGHED or name == "mov") and name not in ("add", "sub"):
                number = ("I", "imm" if name == "mov" else name, immediate)
            if name == "mov" and immediate is not None and ops[0].size >= 4:
                return after, "number", (reg(ops[0]), immediate, number)
            return after, "other", (killed, number)
        width, first = memory.size, ops[0]
        writes = bool(memory.access & capstone.CS_AC_WRITE)
        reads = bool(memory.access & capstone.CS_AC_READ) or not writes
        weighed = name if immediate is None or name not in WEIGHED else f"{name} {immediate:x}"
        target = reg(first) if name == "mov" and first.type == x86.X86_OP_REG and first.size == 8 else -1
        source = reg(ops[1]) if name == "mov" and first.type == x86.X86_OP_MEM and ops[1].type == x86.X86_OP_REG and width == 8 else -1
        return after, "memory", (place(memory), "W" if writes else "R", width, weighed, target, source, killed, reads)


class Walk:
    """A value is (path, offset), the address found at the end of a path plus an offset, or None.

    The path of a plain number is "#" and that of an address in the player's own data "@".
    """

    def __init__(self, image):
        self.image = image

    def run(self, entry):
        self.out = []
        registers = [None] * 16
        for position, register in enumerate((RCX, RDX, 8, 9)):
            registers[register] = ((f"A{position}",), 0)
        registers[RSP] = (("S",), 0)
        stack = {0x28 + 8 * k: ((f"A{4 + k}",), 0) for k in range(8)}
        self.follow(entry, registers, stack, BUDGET, (entry,))
        return self.out

    def note(self, kind, value, offset, width, name):
        path = value[0] + ((value[1] + offset) & 0xFFFFFFFF if value[1] + offset >= 0 else value[1] + offset,)
        self.out.append((kind, path, width, name))
        return path

    def resolve(self, registers, place):
        """(value, offset) of a memory operand, ("G", address) for the image, or None"""
        if place[0] == "rip":
            return "G", place[1]
        if place[0] != "mem" or place[1] < 0:
            return None
        base = registers[place[1]]
        if base is None:
            return None
        offset = place[3]
        if place[2] >= 0:
            picked = registers[place[2]]
            if picked is None or picked[0] != NUMBER:
                if base[0] == ADDRESS:
                    return "I", (("G", base[1] + offset), 0), 0
                return None if base[0] == NUMBER else ("I", base, offset)
            offset += picked[1] * place[4]
        if base[0] == ADDRESS:
            return "G", base[1] + offset
        return None if base[0] == NUMBER else ("M", base, offset)

    def follow(self, entry, registers, stack, budget, chain):
        """Walks every branch once and returns what the first return leaves in rax"""
        image, seen, waiting, result, first = self.image, set(), [(entry, list(registers), stack)], None, True
        spent = 0
        while waiting and spent < budget:
            at, registers, stack = waiting.pop()
            while spent < budget and at not in seen:
                seen.add(at)
                decoded = image.decode(at)
                if decoded is None:
                    break
                spent += 1
                at, kind, what = decoded
                if kind == "ret":
                    if first:
                        result, first = registers[RAX], False
                    break
                if kind == "stop":
                    break
                if kind in ("jmp", "call"):
                    outside = not image.inside(image.code, what)
                    inline = not outside and what not in chain and len(chain) < 7 and (kind == "call" or what not in seen)
                    near = kind == "jmp" and abs(what - entry) < 0x4000 and what not in chain
                    if kind == "jmp" and (near or outside):
                        at = what
                        if outside:
                            break
                        continue
                    value = None
                    if inline:
                        inner = list(registers)
                        if kind == "call" and inner[RSP]:
                            inner[RSP] = (inner[RSP][0], inner[RSP][1] - 8)
                        value = self.follow(what, inner, stack, max(budget // SHARE, 12), chain + (what,))
                    if kind == "jmp":
                        if first:
                            result, first = value, False
                        break
                    for register in VOLATILE:
                        registers[register] = None
                    registers[RAX] = value
                    continue
                if kind in ("callptr", "leave"):
                    if what and what[0] == "rip":
                        name = image.imports.get(what[1])
                        self.out.append(("F", name) if name else ("R", ("G", what[1]), 8, "call"))
                    elif what and what[0] == "mem":
                        found = self.resolve(registers, what)
                        if found and found[0] == "M" and found[1][0][0] != "S":
                            self.note("R", found[1], found[2], 8, "call")
                    if kind == "leave":
                        break
                    for register in VOLATILE:
                        registers[register] = None
                    continue
                if kind == "jcc":
                    if what not in seen:
                        waiting.append((what, list(registers), dict(stack)))
                    continue
                if kind == "push":
                    if registers[RSP]:
                        registers[RSP] = (registers[RSP][0], registers[RSP][1] - 8)
                        stack[registers[RSP][1]] = registers[what] if what >= 0 else None
                elif kind == "pop":
                    if registers[RSP]:
                        top = registers[RSP]
                        registers[RSP] = (top[0], top[1] + 8)
                        if what >= 0:
                            registers[what] = stack.get(top[1])
                elif kind == "copy":
                    target, source, whole = what
                    value = registers[source] if source >= 0 else None
                    if target >= 0:
                        registers[target] = value if whole or value and value[0] == NUMBER else None
                elif kind == "number":
                    if what[0] >= 0:
                        registers[what[0]] = (NUMBER, what[1])
                    if what[2]:
                        self.out.append(what[2])
                elif kind == "add":
                    if what[0] >= 0 and registers[what[0]]:
                        registers[what[0]] = (registers[what[0]][0], registers[what[0]][1] + what[1])
                elif kind == "lea":
                    target, place, size = what
                    found = self.resolve(registers, place)
                    value = None
                    if found and found[0] == "G":
                        if image.inside(image.constant, found[1]):
                            text = image.text(found[1])
                            if text:
                                self.out.append(("S", text))
                        elif not image.inside(image.code, found[1]):
                            value = (ADDRESS, found[1])
                    elif found and found[0] == "M" and size == 8:
                        value = (found[1][0], found[1][1] + found[2])
                    if target >= 0:
                        registers[target] = value
                elif kind == "other":
                    for register in what[0]:
                        registers[register] = None
                    if what[1]:
                        self.out.append(what[1])
                elif kind == "memory":
                    place, access, width, name, target, source, killed, reads = what
                    found, loaded = self.resolve(registers, place), None
                    if found and found[0] == "G":
                        address = found[1]
                        if image.inside(image.constant, address):
                            if reads and width >= 4:
                                self.out.append(("K", bytes(image.data[address:address + width]).hex()))
                        else:
                            self.out.append((access, ("G", address), width, name))
                            loaded = (("G", address), 0)
                    elif found and found[1][0] == ("S",):
                        slot = found[1][1] + found[2]
                        if found[0] == "M":
                            if access == "W":
                                stack[slot] = registers[source] if source >= 0 else None
                            else:
                                loaded = stack.get(slot)
                    elif found and found[0] == "M":
                        path = self.note(access, found[1], found[2], width, name)
                        if len(path) < 7:
                            loaded = (path, 0)
                    elif found:
                        self.out.append((access, found[1][0] + ("*",), width, name))
                    for register in killed:
                        registers[register] = None
                    if target >= 0:
                        registers[target] = loaded
        return result


def walk_part(job):
    path, functions = job
    walk = Walk(Image(path))
    return {function: walk.run(function) for function in functions}


def walk_all(path, functions):
    """{function: the data it uses} for the given functions of one player"""
    functions, out = sorted(functions), {}
    with Pool(12) as pool:
        for part in pool.imap_unordered(walk_part, [(path, functions[k::24]) for k in range(24)]):
            out.update(part)
    return out
