"""Maps obfuscated GameAssembly export names back to il2cpp API names.

usage: exportmap.py <game dir> <stock UnityPlayer.dll> <reference GameAssembly.dll> [-o map.json]
"""
import argparse, json, re, struct, sys
from collections import defaultdict
from pathlib import Path

import capstone
from capstone import x86

LEA_RIP = re.compile(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]')
CSTR = re.compile(rb'(?<=\0)([A-Za-z0-9_]{6,80})\0')


class Pe:
    def __init__(self, path):
        b = self.b = Path(path).read_bytes()
        pe = struct.unpack_from('<I', b, 0x3C)[0]
        table = pe + 24 + struct.unpack_from('<H', b, pe + 20)[0]
        self.sections = [struct.unpack_from('<8sIIII', b, table + 40 * i) for i in range(struct.unpack_from('<H', b, pe + 6)[0])]
        self.dirs = [struct.unpack_from('<II', b, pe + 24 + 112 + 8 * i) for i in range(16)]

    def off(self, rva):
        for _, vsize, va, rsize, raw in self.sections:
            if va <= rva < va + max(vsize, rsize):
                return rva - va + raw
        raise ValueError(f'rva {rva:#x} outside every section')

    def rva(self, off):
        for _, _, va, rsize, raw in self.sections:
            if raw <= off < raw + rsize:
                return off - raw + va

    def cstr(self, rva):
        o = self.off(rva)
        return self.b[o:self.b.index(b'\0', o)].decode('latin1')

    def exports(self):
        e = self.off(self.dirs[0][0])
        _, nfuncs, nnames, funcs, names, ordinals = struct.unpack_from('<IIIIII', self.b, e + 16)
        rvas = [struct.unpack_from('<I', self.b, self.off(funcs) + 4 * i)[0] for i in range(nfuncs)]
        out = {}
        for i in range(nnames):
            name = self.cstr(struct.unpack_from('<I', self.b, self.off(names) + 4 * i)[0])
            out[name] = rvas[struct.unpack_from('<H', self.b, self.off(ordinals) + 2 * i)[0]]
        return out

    def leaf(self, rva):
        """Bytes of a getter-sized function with no relative operands, else None."""
        code = self.b[self.off(rva):self.off(rva) + 16]
        end = code.find(b'\xc3')
        if end < 0 or b'\xe8' in code[:end] or b'\xe9' in code[:end] or b'\x05' in code[:end]:
            return None
        return code[:end + 1]

    def disasm(self, rva, size):
        if not hasattr(self, 'md'):
            self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            self.md.detail = True
        return self.md.disasm(self.b[self.off(rva):self.off(rva) + size], rva)

    def fields(self, rva):
        """Struct displacements the function reads, first four. Survives the argument guards Arena adds."""
        out = []
        for ins in self.disasm(rva, 0x100):
            if ins.mnemonic in ('mov', 'movzx', 'movsx', 'movsxd'):
                for op in ins.operands:
                    if op.type == x86.X86_OP_MEM and op.mem.base not in (0, x86.X86_REG_RSP, x86.X86_REG_RIP) and op.mem.index == 0:
                        out.append(op.mem.disp)
            if ins.mnemonic in ('ret', 'jmp', 'int3') or len(out) == 4:
                break
        return tuple(out)

    def guard(self, rva):
        """'key' for a 32-byte compare of an extra argument, 'token' for a checker returning bool, else None."""
        prev = None
        for ins in self.disasm(rva, 0xc0):
            if prev and prev.mnemonic == 'call' and ins.mnemonic == 'test':
                if ins.op_str == 'eax, eax':
                    return 'key'
                if ins.op_str == 'al, al':
                    return 'token'
            if ins.mnemonic in ('ret', 'int3'):
                return None
            prev = ins
        return None

    def loader_names(self, wanted):
        """Names in the order the player's API loader references them through lea reg,[rip+string]."""
        strings = {}
        for m in CSTR.finditer(self.b):
            if wanted(m.group(1).decode()):
                strings[self.rva(m.start(1))] = m.group(1).decode()
        _, _, va, rsize, raw = next(s for s in self.sections if s[0].startswith(b'.text'))
        refs = []
        for m in LEA_RIP.finditer(self.b, raw, raw + rsize):
            target = va + m.start() - raw + 7 + struct.unpack_from('<i', self.b, m.start() + 3)[0]
            if target in strings:
                refs.append((va + m.start() - raw, strings[target]))
        # The loader is one dense run. Stray references elsewhere are not part of it.
        runs, run = [], []
        for ref in refs:
            if run and ref[0] - run[-1][0] > 0x200:
                runs.append(run)
                run = []
            run.append(ref)
        runs.append(run)
        return [name for _, name in max(runs, key=len)]


def align(game, stock, agrees):
    """Global alignment of the two loader sequences. agrees(i, name) is +1, -1 or 0 from body anchors."""
    gap = -0.3
    n, m = len(game), len(stock)
    score = [[0.0] * (m + 1) for _ in range(n + 1)]
    move = [[''] * (m + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        score[i][0], move[i][0] = i * gap, 'g'
    for j in range(1, m + 1):
        score[0][j], move[0][j] = j * gap, 's'
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            score[i][j], move[i][j] = max(
                (score[i - 1][j - 1] + 0.1 + agrees(i - 1, stock[j - 1]), 'd'),
                (score[i - 1][j] + gap, 'g'),
                (score[i][j - 1] + gap, 's'))
    pairs, inserted, i, j = {}, [], n, m
    while i or j:
        step = move[i][j]
        if step == 'd':
            pairs[game[i - 1]] = stock[j - 1]
            i, j = i - 1, j - 1
        elif step == 'g':
            inserted.append(game[i - 1])
            i -= 1
        else:
            j -= 1
    return pairs, inserted[::-1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('game')
    ap.add_argument('stock_player', help='UnityPlayer.dll of a stock player on the same Unity line')
    ap.add_argument('reference', help='GameAssembly.dll built by that Unity line with real il2cpp_* names, ideally Master')
    ap.add_argument('-o', '--output', default='exportmap.json')
    a = ap.parse_args()

    game = Path(a.game)
    assembly = Pe(game / 'GameAssembly.dll')
    exports = assembly.exports()
    sequence = Pe(game / 'UnityPlayer.dll').loader_names(lambda s: s in exports)
    stock = Pe(a.stock_player).loader_names(lambda s: s.startswith('il2cpp_'))

    reference = Pe(a.reference)
    by_leaf = defaultdict(set)
    for name, rva in reference.exports().items():
        if name.startswith('il2cpp_') and reference.leaf(rva):
            by_leaf[reference.leaf(rva)].add(name)

    ref_exports = reference.exports()

    def agrees(i, real):
        rva = exports[sequence[i]]
        body = assembly.leaf(rva)
        if body in by_leaf:
            return 1 if real in by_leaf[body] else -1
        # Field reads are weaker evidence. Unrelated getters can share an offset, so a mismatch scores 0.
        own = assembly.fields(rva)
        return 0.5 if own and real in ref_exports and own == reference.fields(ref_exports[real]) else 0

    pairs, inserted = align(sequence, stock, agrees)
    anchors = [agrees(sequence.index(o), r) for o, r in pairs.items()]
    entries = {o: {'name': r, 'rva': f'{exports[o]:#x}', 'guard': assembly.guard(exports[o])} for o, r in pairs.items()}
    unreferenced = sorted(n for n in exports if n not in sequence)
    Path(a.output).write_text(json.dumps({
        'mapped': entries,
        'game_only_loader_names': inserted,
        'not_in_loader': {n: f'{exports[n]:#x}' for n in unreferenced},
    }, indent=1))
    print(f'{len(entries)} mapped ({sum(bool(e["guard"]) for e in entries.values())} guarded), anchors {sum(x > 0 for x in anchors)} agree / {sum(x < 0 for x in anchors)} disagree, '
          f'{len(inserted)} game-only loader names, {len(unreferenced)} exports outside the loader -> {a.output}')


if __name__ == '__main__':
    sys.exit(main())
