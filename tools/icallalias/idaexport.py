# IDAPython, run headless on an analysed player:
#   idat -A -S"idaexport.py <rvas.json> <out.json>" UnityPlayer.dll.i64
# Decompiles every listed function and the helpers it calls, two levels down, for icallalias.py solve.
import json

import ida_auto
import ida_funcs
import ida_hexrays
import ida_name
import idaapi
import idautils
import idc

ida_auto.auto_wait()
rvas = json.load(open(idc.ARGV[1]))
base = idaapi.get_imagebase()
ida_hexrays.init_hexrays_plugin()
# A large function is distinctive on its own, and its callees would pull in half the engine
MAX_DECOMPILED = 0x1800
MAX_FOLLOWED = 0x300


def callees(func):
    out = []
    for item in idautils.FuncItems(func.start_ea):
        for ref in idautils.CodeRefsFrom(item, False):
            target = ida_funcs.get_func(ref)
            if target and target.start_ea == ref and ref != func.start_ea and ref not in out:
                out.append(ref)
    return out


def describe(ea, depth):
    func = ida_funcs.get_func(ea)
    if not func or func.start_ea != ea:
        ida_funcs.add_func(ea)
        func = ida_funcs.get_func(ea)
    entry = {"name": ida_name.get_name(ea), "size": func.size() if func else 0, "pseudo": None, "calls": []}
    if not func or func.start_ea != ea:
        return entry
    if depth == 0 or func.size() <= MAX_FOLLOWED:
        entry["calls"] = [c - base for c in callees(func)][:12]
    if func.size() <= MAX_DECOMPILED:
        try:
            entry["pseudo"] = str(ida_hexrays.decompile(ea))
        except Exception:
            pass
    return entry


out = {}
frontier = [base + r for r in rvas]
for depth in range(3):
    following = []
    for count, ea in enumerate(frontier):
        if ea - base in out:
            continue
        entry = out[ea - base] = describe(ea, depth)
        following += [base + c for c in entry["calls"]]
        if count % 2000 == 0:
            print("EXPORT depth %d: %d of %d" % (depth, count, len(frontier)))
    frontier = following

json.dump(out, open(idc.ARGV[2], "w"))
print("EXPORT DONE: %d functions, %d decompiled" % (len(out), sum(1 for e in out.values() if e["pseudo"])))
idc.qexit(0)
