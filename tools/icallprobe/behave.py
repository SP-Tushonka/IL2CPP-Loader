"""Names engine icalls by what they do.

A project built with the stock editor runs twice, once on the stock player and once on the client's
player. Both runs make the same engine objects and call property getters and setters on them. On the
stock player every call goes to a known icall. On the client's player each unnamed entry of the right
table and name length is tried in its place. An entry gets a name when it alone answers the way the
stock icall did, and the answer follows the values that were set.
"""
import argparse
import ctypes
import json
import os
import pickle
import re
import shutil
import struct
import subprocess
import sys
import time
import zlib
from collections import Counter, defaultdict
from ctypes import wintypes
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "icallalias"))
import icallalias

INTS = {"System.Boolean": 1, "System.Byte": 1, "System.SByte": 1, "System.Int16": 2, "System.UInt16": 2, "System.Char": 2,
        "System.Int32": 4, "System.UInt32": 4, "System.Int64": 8, "System.UInt64": 8}
FLOATS = {"System.Single": 4, "System.Double": 8}
POINTERS = {"System.IntPtr", "System.UIntPtr"}
SPAN = "UnityEngine.Bindings.ManagedSpanWrapper"

# A class the engine cannot create on its own is tested on one of its subclasses
CONCRETE = {
    "UnityEngine.Object": "UnityEngine.GameObject",
    "UnityEngine.Component": "UnityEngine.Transform",
    "UnityEngine.Behaviour": "UnityEngine.Light",
    "UnityEngine.Renderer": "UnityEngine.MeshRenderer",
    "UnityEngine.Collider": "UnityEngine.BoxCollider",
    "UnityEngine.Collider2D": "UnityEngine.BoxCollider2D",
    "UnityEngine.Joint": "UnityEngine.FixedJoint",
    "UnityEngine.Joint2D": "UnityEngine.FixedJoint2D",
    "UnityEngine.AnchoredJoint2D": "UnityEngine.FixedJoint2D",
    "UnityEngine.Effector2D": "UnityEngine.AreaEffector2D",
    "UnityEngine.PhysicsUpdateBehaviour2D": "UnityEngine.ConstantForce2D",
    "UnityEngine.Texture": "UnityEngine.Texture2D",
    "UnityEngine.Motion": "UnityEngine.AnimationClip",
    "UnityEngine.RuntimeAnimatorController": "UnityEngine.AnimatorOverrideController",
    "UnityEngine.AudioBehaviour": "UnityEngine.AudioSource",
    "UnityEngine.GridLayout": "UnityEngine.Grid",
    "UnityEngine.Tilemaps.TileBase": "UnityEngine.Tilemaps.Tile",
}
# A bucket that could hold one of these is never tried, because every entry in it gets called with
# arguments meant for something else. These reach the operating system, a device or the network. Windows
# stopped with a memory management bugcheck during a run that let the Baselib bindings through.
# A call that only ends the player is ruled out when it happens instead
DENY = re.compile(r"Unity\.Baselib\.|LowLevel|Unsafe|Memory|Diagnostics\.Utils|UnityEngine\.Windows\.|\.IO\.File|"
                  r"AndroidJNI|OpenURL|WebCam|Microphone|Analytics|RemoteSettings|RemoteConfig|PerformanceReporting|"
                  r"CrashReport|WebRequest|Networking|Ping::|UnityConnect|Connection|::Connect|Social|CopyBuffer|Clipboard|Cursor::|Display::|"
                  r"Screen::|LocationService|Handheld|Caching::|PlayerPrefs|Application::(Quit|Unload|ExternalCall)")
# Windows calls that change nothing outside the calling thread. An entry that reaches any other import
# within a few calls is never called at all
HARMLESS = set("""TlsGetValue TlsSetValue TlsAlloc GetLastError SetLastError QueryPerformanceCounter
QueryPerformanceFrequency GetCurrentThreadId GetCurrentProcessId GetCurrentThread GetCurrentProcess SwitchToThread
Sleep SleepEx AcquireSRWLockExclusive ReleaseSRWLockExclusive AcquireSRWLockShared ReleaseSRWLockShared
TryAcquireSRWLockExclusive TryAcquireSRWLockShared EnterCriticalSection LeaveCriticalSection TryEnterCriticalSection
InitializeCriticalSection InitializeCriticalSectionAndSpinCount InitializeCriticalSectionEx DeleteCriticalSection
WakeByAddressSingle WakeByAddressAll WaitOnAddress MultiByteToWideChar WideCharToMultiByte GetSystemInfo
GetNativeSystemInfo GetTickCount GetTickCount64 GetSystemTimeAsFileTime GetSystemTimePreciseAsFileTime
IsDebuggerPresent OutputDebugStringA OutputDebugStringW HeapAlloc HeapFree HeapReAlloc HeapSize GetProcessHeap
lstrlenA lstrlenW InitializeSRWLock InitializeConditionVariable WakeConditionVariable WakeAllConditionVariable
SleepConditionVariableSRW SleepConditionVariableCS IsProcessorFeaturePresent EncodePointer DecodePointer
RtlCaptureContext RtlLookupFunctionEntry RtlVirtualUnwind RtlPcToFileHeader InterlockedPushEntrySList
InterlockedPopEntrySList InitializeSListHead QueryInterruptTime GetLogicalProcessorInformationEx
GetSystemPowerStatus GetACP GetOEMCP IsValidCodePage GetCPInfo""".split())
INT_VALUES, FLAG_VALUES, FLOAT_VALUES = (1, 2, 0), (1, 0, 1), (0.37, 0.61, 1.5)
TEXT_VALUES = ("probe one", "probe two!", "p3")
OK = "C\tok"
MEMORY_LIMIT = 2 << 30
QUIET_SECONDS = 12
WATCHERS = 600


class Shapes:
    """Call shapes of engine icalls, from sigdump's output"""

    def __init__(self, path):
        dump = json.loads(Path(path).read_text(encoding="utf-8"))
        self.icalls = {i["name"]: i for i in dump["icalls"]}
        self.types = dump["types"]
        self.layouts = {}

    def is_a(self, name, base):
        for _ in range(32):
            if not name:
                return False
            if name == base:
                return True
            name = (self.types.get(name) or {}).get("parent")
        return False

    def scalar(self, name):
        """(kind, size) of a value passed in a register, or None"""
        if name in INTS:
            return ("i", INTS[name])
        if name in FLOATS:
            return ("f", FLOATS[name])
        entry = self.types.get(name)
        if entry and entry["parent"] == "System.Enum" and entry["fields"]:
            return ("i", INTS.get(entry["fields"][0]["type"], 4))
        return None

    def layout(self, name):
        """([(offset, kind, size)] leaves, size, alignment) of a blittable struct, or None"""
        if name in self.layouts:
            return self.layouts[name]
        self.layouts[name] = None
        entry = self.types.get(name)
        if not entry or entry["parent"] != "System.ValueType" or not entry["fields"]:
            return None
        leaves, at, widest = [], 0, 1
        for field in entry["fields"]:
            kind = self.scalar(field["type"])
            if kind:
                inner, size, align = [(0, kind[0], kind[1])], kind[1], kind[1]
            elif field["type"] in POINTERS or field["type"].endswith("*"):
                inner, size, align = [(0, "p", 8)], 8, 8
            else:
                nested = self.layout(field["type"])
                if not nested:
                    return None
                inner, size, align = nested
            if field["offset"] >= 0:
                at = field["offset"]
            at = (at + align - 1) // align * align
            leaves += [(at + o, k, s) for o, k, s in inner]
            at += size
            widest = max(widest, align)
        size = max((at + widest - 1) // widest * widest, entry["size"])
        self.layouts[name] = (leaves, size, widest)
        return self.layouts[name]

    def module_owner(self, name):
        """The engine object a wrapper struct such as a particle module holds"""
        entry = self.types.get(name)
        if not entry or entry["parent"] != "System.ValueType" or len(entry["fields"]) != 1:
            return None
        owner = entry["fields"][0]["type"]
        return owner if self.is_a(owner, "UnityEngine.Object") else None

    def owner(self, real):
        """(self kind, class) and the remaining parameter types. The kind is None for a static call"""
        s = self.icalls[real]
        cls, method = real.split("::")
        takes = list(s["takes"])
        if not s["static"]:
            if self.types[cls]["parent"] == "System.ValueType":
                owner = self.module_owner(cls)
                return (("w", owner) if owner else ("?", cls)), takes
            return ("o", cls), takes
        if method.endswith("_Injected"):
            wrapper = s.get("wrapper")
            if not wrapper:
                return ("?", cls), takes
            if not wrapper["static"]:
                if not takes:
                    return ("?", cls), takes
                first = takes.pop(0)
                if first == "System.IntPtr":
                    return ("p", cls), takes
                if first.endswith("&") and self.module_owner(first[:-1]):
                    return ("w", self.module_owner(first[:-1])), takes
                return ("?", cls), takes
        return (None, None), takes

    def shape(self, real):
        """(self, role, value kind) of a simple property accessor, or None"""
        s = self.icalls.get(real)
        if not s:
            return None
        method = real.split("::")[1]
        role = "get" if method.startswith("get_") else "set" if method.startswith("set_") else None
        own, takes = self.owner(real)
        if own[0] == "?" or not role:
            return None
        wrapper = s.get("wrapper") or {}
        if role == "get":
            if not takes and self.scalar(s["returns"]):
                return own, role, self.scalar(s["returns"])
            if s["returns"] != "System.Void" or len(takes) != 1 or not takes[0].endswith("&"):
                return None
            inner, text = takes[0][:-1], wrapper.get("returns") == "System.String"
        else:
            if s["returns"] != "System.Void" or len(takes) != 1:
                return None
            if self.scalar(takes[0]):
                return own, role, self.scalar(takes[0])
            if not takes[0].endswith("&"):
                return None
            inner, text = takes[0][:-1], wrapper.get("takes") == ["System.String"]
        if inner == SPAN:
            return (own, role, ("t", 16)) if text else None
        return (own, role, ("s", inner)) if self.layout(inner) else None

    def method(self, real):
        """(self, parameters, return kind) of an icall that takes and gives plain values only, or None.

        A parameter is a scalar kind, or ("r", struct) for a struct the icall fills, or ("q", struct) for one
        it reads.
        """
        s = self.icalls.get(real)
        if not s:
            return None
        own, takes = self.owner(real)
        if own[0] == "?":
            return None
        outs = (s.get("outs") or [False] * len(s["takes"]))[len(s["takes"]) - len(takes):]
        parameters = []
        for taken, out in zip(takes, outs):
            if self.scalar(taken):
                parameters.append(self.scalar(taken))
            elif taken.endswith("&") and taken[:-1] != SPAN and self.layout(taken[:-1]):
                parameters.append(("r" if out else "q", taken[:-1]))
            else:
                return None
        returns = None if s["returns"] == "System.Void" else self.scalar(s["returns"]) or (("p", 8) if s["returns"] in POINTERS else None)
        if s["returns"] != "System.Void" and not returns:
            return None
        return own, tuple(parameters), returns


def twin(real):
    cls, method = real.split("::")
    return cls + "::" + ("set_" if method[0] == "g" else "get_") + method[4:]


def instance(own):
    return CONCRETE.get(own[1], own[1]) if own[0] else None


def os_reach(player, decompiled):
    """A function that lists the Windows and baselib calls a client function reaches within four calls"""
    import pefile
    pe = pefile.PE(player, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                           pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
    imports = {imported.name.decode() for group in (getattr(pe, "DIRECTORY_ENTRY_IMPORT", []), getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []))
               for entry in group for imported in entry.imports if imported.name}
    risky = sorted(imports - HARMLESS, key=len, reverse=True)
    pattern = re.compile(r"\b(" + "|".join(map(re.escape, risky)) + r"|Baselib_\w+)\(")
    direct = {rva: set(pattern.findall(entry.get("pseudo") or "")) for rva, entry in decompiled.entries.items()}

    def reaches(rva):
        seen, frontier, found = {rva}, [rva], set()
        for _ in range(5):
            following = []
            for function in frontier:
                found |= direct.get(function, set())
                for called in (decompiled.entries.get(function) or {}).get("calls", []):
                    if called not in seen and called in decompiled.entries:
                        seen.add(called)
                        following.append(called)
            frontier = following
        return sorted(found)

    return reaches


def tables(args):
    """Writes the client's tables with the names already known, which is what a run starts from"""
    player, found, groups, _, known, _ = icallalias.load_build(args)
    for solved in args.solved:
        known.update((name, real) for real, name in icallalias.ALIAS.findall(Path(solved).read_text(encoding="utf-8")))
    for line in Path(args.without).read_text(encoding="utf-8").splitlines() if args.without else ():
        real, name = line.split("\t")
        if known.get(name) == real:
            del known[name]
    group_of = {real: group for group, reals in groups.items() for real in reals}
    funcs = [func for _, funcs in found for func in funcs]
    decompiled = icallalias.Decompiled(args.decompiled, funcs)
    reaches = os_reach(args.player, decompiled)
    out = []
    for names, funcs in found:
        votes = Counter(group_of.get(known[n]) for n in names if n in known)
        votes.pop(None, None)
        out.append({"entries": [[n, f, decompiled.arguments(f), reaches(f)] for n, f in zip(names, funcs)],
                    "groups": sorted(str(g) for g in votes)})
    stock = {str(group): reals for group, reals in groups.items()}
    Path(args.output).write_text(json.dumps({"stamp": player.stamp, "tables": out, "groups": stock, "known": known}), encoding="utf-8")
    print(f"wrote {len(out)} tables and {len(known)} known names to {args.output}")


def setup(args):
    """Copies the built project into a folder for each engine and gives the client's one what its player needs"""
    data = json.loads(Path(args.tables).read_text(encoding="utf-8"))
    exports = json.loads(Path(args.exports).read_text(encoding="utf-8"))
    for folder, client in ((Path(args.stock_folder), False), (Path(args.client_folder), True)):
        shutil.rmtree(folder, ignore_errors=True)
        shutil.copytree(args.build, folder, ignore=shutil.ignore_patterns("*_DoNotShip", "*_ButDontShipItWithYourGame"))
        shutil.copy(args.probe, folder / "version.dll")
        if not client:
            continue
        shutil.copy(args.player, folder / "UnityPlayer.dll")
        # The engine's own managed code only runs on the icalls that already have a name
        names = [f"{real}\t{name}\n" for name, real in sorted(data["known"].items(), key=lambda item: item[1])]
        (folder / "icallprobe_names.tsv").write_text("".join(names), encoding="ascii")
        lines = [f"{entry['name']}\t{export}\n" for export, entry in exports["mapped"].items()]
        lines += [f"!\t{export}\n" for export in exports["game_only_loader_names"]]
        (folder / "icallprobe_exports.tsv").write_text("".join(lines), encoding="ascii")
    print(f"prepared {args.stock_folder} and {args.client_folder}")


class Plan:
    """What is known about the client's tables, and which entries each unnamed stock icall could be"""

    def __init__(self, path, shapes, holdout, fold=0, methods=False):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.stamp, self.shapes = data["stamp"], shapes
        self.known = dict(data["known"])
        entries = [entry for table in data["tables"] for entry in table["entries"]]
        self.func = {name: func for name, func, _, _ in entries}
        self.arity = {name: arity for name, _, arity, _ in entries}
        self.reach = {name: reach for name, _, _, reach in entries}
        self.hidden = {}
        voted = {name for table in data["tables"] if table["groups"] for name, _, _, _ in table["entries"]}
        if holdout:
            for name, real in sorted(self.known.items()):
                tried = shapes.method(real) if methods else shapes.shape(real)
                if name in voted and tried and zlib.crc32(real.encode()) % 5 == fold:
                    self.hidden[real] = name
                    del self.known[name]
        self.random_of = {real: name for name, real in self.known.items()}
        named = set(self.random_of)
        # A stock icall can sit in any table that registers part of its stock group
        self.entries, self.reals = defaultdict(list), defaultdict(list)
        tables_of = defaultdict(set)
        for index, table in enumerate(data["tables"]):
            for group in table["groups"]:
                tables_of[group].add(index)
            for name, _, _, _ in table["entries"]:
                if name not in self.known:
                    self.entries[index, len(name)].append(name)
        self.key = {}
        for group, reals in data["groups"].items():
            where = tuple(sorted(tables_of.get(group, ())))
            for real in reals:
                if real not in named and where:
                    self.key[real] = (where, len(real))
                    self.reals[where, len(real)].append(real)

    def avoid(self, real):
        """True for a named icall that is not even called the right way, because it reaches outside the player"""
        name = self.random_of.get(real) or self.hidden.get(real)
        return bool(DENY.search(real) or (name and self.reach[name]))

    def universe(self, key, own, stock):
        """(name, argument count) of everything an icall of one key could be registered as on one engine.

        The client's side is every unnamed entry, counted by the decompiler. The stock side is known, so it
        only holds the icalls that take the same kind of object.
        """
        where, length = key
        if not stock:
            return [(name, self.arity[name]) for index in where for name in self.entries[index, length] if not self.reach[name]]
        out = []
        for other, reals in self.reals.items():
            if other[1] != length or not set(other[0]) & set(where):
                continue
            for real in reals:
                theirs, takes = self.shapes.owner(real)
                if theirs[0] != own[0] or (own[0] and not self.shapes.is_a(instance(own), theirs[1])):
                    continue
                out.append((real, len(takes) + (1 if own[0] else 0)))
        return out


class Script:
    def __init__(self):
        self.lines, self.index, self.names, self.experiments = [], {}, [], []

    def function(self, name):
        if name not in self.index:
            self.index[name] = len(self.index)
            self.names.append(name)
            self.lines.append(f"F\t{self.index[name]}\t{name}")
        return self.index[name]

    def experiment(self, meta, cls, calls):
        """Adds one experiment. A call is (label, line), and the labels say what each result line is"""
        self.lines.append(f"X\t{len(self.experiments)}")
        if cls:
            self.lines.append(f"N\t0\t{cls}")
        self.experiments.append((meta, cls, len(self.lines), [label for label, _ in calls]))
        self.lines += [line for _, line in calls]

    def call(self, experiment, number):
        """(function name, class, argument kinds) of one call, which is how a call that ends a run is told apart"""
        _, cls, start, _ = self.experiments[experiment]
        tokens = self.lines[start + number].split("\t")
        return self.names[int(tokens[1])], cls or "", "".join(token[0] for token in tokens[3:])


def value_bytes(shapes, value, turn):
    leaves, size, _ = shapes.layout(value[1])
    buffer = bytearray(size)
    for position, (offset, leaf, width) in enumerate(leaves):
        if leaf == "f":
            buffer[offset:offset + width] = struct.pack("<f" if width == 4 else "<d", FLOAT_VALUES[turn] + 0.11 * position)
        elif leaf == "i":
            buffer[offset:offset + width] = (FLAG_VALUES if width == 1 else INT_VALUES)[turn].to_bytes(width, "little")
    return buffer.hex()


def value_token(shapes, value, turn):
    kind = value[0]
    if kind == "i":
        return f"i{(FLAG_VALUES if value[1] == 1 else INT_VALUES)[turn]:x}"
    if kind == "f":
        raw = struct.pack("<f" if value[1] == 4 else "<d", FLOAT_VALUES[turn])
        return f"i{int.from_bytes(raw, 'little'):x}"
    if kind == "t":
        return "s" + TEXT_VALUES[turn].encode("utf-16-le").hex()
    return "b" + value_bytes(shapes, value, turn)


def self_tokens(own):
    return [own[0] + "0"] if own[0] else []


def read_op(shapes, function, own, value):
    if value[0] in "if":
        return "\t".join(["C", str(function), f"{value[0]}{value[1]}"] + self_tokens(own))
    last = "t" if value[0] == "t" else f"r{shapes.layout(value[1])[1]}"
    return "\t".join(["C", str(function), "v"] + self_tokens(own) + [last])


def write_op(shapes, function, own, value, turn):
    return "\t".join(["C", str(function), "v"] + self_tokens(own) + [value_token(shapes, value, turn)])


def targets(plan):
    """Sorts the unnamed accessors by what can be held fixed while they are tried"""
    shapes, known = plan.shapes, set(plan.random_of)
    denied = {key for key, reals in plan.reals.items() if any(DENY.search(real) for real in reals)}
    getters, setters, pairs, alone = [], [], defaultdict(list), defaultdict(list)
    for real, key in sorted(plan.key.items()):
        shape = shapes.shape(real)
        if not shape or any(other[1] == key[1] and set(other[0]) & set(key[0]) for other in denied):
            continue
        own, role, value = shape
        other = twin(real)
        matched = other in shapes.icalls and shapes.shape(other) == (own, "set" if role == "get" else "get", value)
        if matched and other in known:
            if not plan.avoid(other):
                (getters if role == "get" else setters).append((real, other, key, own, value))
        elif matched and plan.key.get(other) == key:
            if role == "get":
                pairs[key, own, value].append((real, other))
        elif role == "get":
            alone[key, own, value].append(real)
    return getters, setters, pairs, alone


def groups_of(plan):
    getters, setters, pairs, alone = targets(plan)
    found = set(pairs) | set(alone)
    found.update((key, own, value) for _, _, key, own, value in getters)
    return found


def wanted_arguments(own, value):
    """How many arguments a getter and a setter of one kind of value take"""
    mine = 1 if own[0] else 0
    return mine + (0 if value[0] in "if" else 1), mine + 1


def build_sorting(plan, stock):
    """One call for every entry that could be a struct getter, to see which of them write to the buffer they get"""
    shapes, script = plan.shapes, Script()
    for key, own, value in sorted(groups_of(plan), key=str):
        if value[0] != "s":
            continue
        want, _ = wanted_arguments(own, value)
        for name, arity in plan.universe(key, own, stock):
            if arity is None or arity <= want:
                line = "\t".join(["C", str(script.function(name)), "v"] + self_tokens(own) + ["q" + value_bytes(shapes, value, 0)])
                script.experiment(("sort", (key, own, value), name), instance(own), [(("r", name), line)])
    return script


def sorted_readers(plan, script, results):
    """The entries of each struct group that filled the buffer, which a setter never does"""
    shapes, out = plan.shapes, defaultdict(list)
    for number, (meta, _, _, _) in enumerate(script.experiments):
        _, group, name = meta
        result = results.get(number)
        if result and result[0].startswith(OK) and result[0] != OK + "\t\t" + value_bytes(shapes, group[2], 0):
            out[group].append(name)
    return out


def build_script(plan, stock, struct_readers):
    """The experiments of one engine. Static properties go last, because what they change outlives an experiment"""
    shapes, script = plan.shapes, Script()
    getters, setters, pairs, alone = targets(plan)
    registered = (lambda real: real) if stock else plan.random_of.get

    def readers(key, own, value):
        want, _ = wanted_arguments(own, value)
        if value[0] == "s":
            return struct_readers.get((key, own, value), [])
        universe = plan.universe(key, own, stock)
        return [n for n, arity in universe if arity == want] + [n for n, arity in universe if arity is None or arity < want]

    def writers(key, own, value):
        _, want = wanted_arguments(own, value)
        return [n for n, arity in plan.universe(key, own, stock) if not stock or arity <= want]

    def sweep(names, own, value):
        return [(("r", name), read_op(shapes, script.function(name), own, value)) for name in names]

    def rounds(reading, writer, own, value):
        """Reads, then three rounds of writing a value and reading again"""
        calls = list(reading)
        for turn in range(3):
            calls.append((("w", turn), write_op(shapes, script.function(writer), own, value, turn)))
            calls += reading
        return calls

    for static in (False, True):
        for real, setter, key, own, value in getters:
            if (own[0] is None) == static:
                script.experiment(("get", real), instance(own), rounds(sweep(readers(key, own, value), own, value), registered(setter), own, value))
        for real, getter, key, own, value in setters:
            if (own[0] is None) == static:
                fixed = sweep([registered(getter)], own, value)
                for name in writers(key, own, value):
                    script.experiment(("set", real, name), instance(own), rounds(fixed, name, own, value))
        for (key, own, value), _ in sorted(pairs.items(), key=str):
            if (own[0] is None) == static:
                reading = readers(key, own, value)
                for name in writers(key, own, value):
                    script.experiment(("pair", (key, own, value), name), instance(own),
                                      rounds(sweep([n for n in reading if n != name], own, value), name, own, value))
        for (key, own, value), _ in sorted(alone.items(), key=str):
            if (own[0] is None) == static:
                reading = sweep(readers(key, own, value), own, value)
                script.experiment(("alone", (key, own, value)), instance(own), reading + reading)
    return script


def build_audit(plan, stock):
    """One round trip for every getter and setter pair that is already named, called by those names alone"""
    shapes, script = plan.shapes, Script()
    registered = (lambda real: real) if stock else plan.random_of.get
    pairs = []
    for real in sorted(plan.random_of):
        shape = shapes.shape(real)
        if shape and shape[1] == "get" and twin(real) in plan.random_of and shapes.shape(twin(real)) == (shape[0], "set", shape[2]):
            if not plan.avoid(real) and not plan.avoid(twin(real)):
                pairs.append((real, shape[0], shape[2]))
    for static in (False, True):
        for real, own, value in pairs:
            if (own[0] is None) != static:
                continue
            reading = [(("r", real), read_op(shapes, script.function(registered(real)), own, value))]
            calls = list(reading)
            for turn in range(3):
                calls.append((("w", turn), write_op(shapes, script.function(registered(twin(real))), own, value, turn)))
                calls += reading
            # Twice, on two objects. A value that differs between them says nothing about the name
            for attempt in range(2):
                script.experiment(("audit", real, attempt), instance(own), calls)
    return script


def audit(args):
    """Lists the named pairs that work as a pair on the stock player and not on the client's"""
    shapes = Shapes(args.signatures)
    plan = Plan(args.tables, shapes, False)
    answers = {}
    for stock, folder in ((True, args.stock_folder), (False, args.client_folder)):
        script = build_audit(plan, stock)
        results = run_named(folder, script, "stock" if stock else "client", args.shards, args.budget)
        answers[stock] = defaultdict(dict)
        for number, (meta, _, _, _) in enumerate(script.experiments):
            if number in results:
                answers[stock][meta[1]][meta[2]] = settle(shapes, shapes.shape(meta[1])[2], results[number])
    disputed, agreed, unsteady, apart, passed = [], 0, 0, 0, set()
    for real, mine in sorted(answers[True].items()):
        static = shapes.shape(real)[0][0] is None
        theirs = answers[False].get(real, {})
        pattern = follows(mine.get(0, ()), static)
        if pattern is None or len(mine) != 2 or len(theirs) != 2:
            continue
        if follows(mine[1], static) != pattern:
            unsteady += 1
        elif follows(theirs[0], static) == pattern and follows(theirs[1], static) == pattern:
            agreed += 1
            passed |= {real, twin(real)}
        else:
            # A pair that still follows what was written is the right pair with some other bytes in its value
            broken = follows(theirs[0], static) is None or follows(theirs[1], static) is None
            apart += not broken
            if not broken:
                passed |= {real, twin(real)}
            if broken:
                disputed.append(real)
            print(f"  {real} and its setter {'do not work as a pair' if broken else 'answer with other values'} on the client")
            for label, lines in (("stock ", mine[0]), ("client", theirs[0])):
                print(f"    {label} " + " | ".join(line[2:].replace("\t", " ").strip() for line in lines[0::2]))
    print(f"{len(answers[True])} named pairs tried, {agreed} answer alike on both engines, {len(disputed)} do not work as a "
          f"pair on the client, {apart} work with other values, {unsteady} differ between two objects on stock")
    checked = sorted({real for path in args.methods for real, _ in icallalias.ALIAS.findall(Path(path).read_text(encoding="utf-8"))
                      if real in plan.random_of and shapes.method(real) and not plan.avoid(real)})
    if checked:
        # Each name of the given tables is called on its own, the way its signature says, on both engines
        raw, given = {}, {}
        for stock, folder in ((True, args.stock_folder), (False, args.client_folder)):
            script = build_effects(plan, stock, only=checked)
            raw[stock] = effects(plan, script, run_named(folder, script, "stock" if stock else "client", args.shards, args.budget))
        for stock in (True, False):
            calm = steady(raw[stock][0], raw[stock][1], raw[not stock][1])
            given[stock] = {group[0]: next(iter(names.values())) for group, names in calm.items()}
        alike, silent, apart = 0, 0, []
        for real in checked:
            mine = given[True].get(real)
            if mine is None or evidence(mine) == "nothing":
                silent += 1
            elif given[False].get(real) == mine:
                alike += 1
                passed.add(real)
            else:
                apart.append(real)
                print(f"  {real} answers differently on the client")
                for label, answer in (("stock ", mine), ("client", given[False].get(real))):
                    print(f"    {label} {str(answer)[:260]}")
        print(f"{len(checked)} names called on their own: {alike} answer alike on both engines, {len(apart)} do not, "
              f"{silent} give nothing to compare on stock")
    else:
        apart = []
    texts = sorted({real for path in args.methods for real, _ in icallalias.ALIAS.findall(Path(path).read_text(encoding="utf-8"))
                    if real in plan.random_of and (shapes.shape(real) or (0, 0, "-"))[1:] == ("get", ("t", 16)) and not plan.avoid(real)})
    if texts:
        # A getter that gives text is read twice on two objects, and the text has to be the same everywhere
        read = {}
        for stock, folder in ((True, args.stock_folder), (False, args.client_folder)):
            script = Script()
            for real in texts:
                own, _, value = shapes.shape(real)
                op = read_op(shapes, script.function(real if stock else plan.random_of[real]), own, value)
                for attempt in range(2):
                    script.experiment(("text", real, attempt), instance(own), [(("r", real), op), (("r", real), op)])
            results = run_named(folder, script, "stock" if stock else "client", args.shards, args.budget)
            read[stock] = defaultdict(set)
            for number, (meta, _, _, _) in enumerate(script.experiments):
                read[stock][meta[1]].update(results.get(number, ("missing",)))
        same = [real for real in texts if len(read[True][real]) == 1 and read[False][real] == read[True][real]
                and next(iter(read[True][real])).startswith(OK + "\t\t") and len(next(iter(read[True][real]))) > len(OK) + 2]
        passed.update(same)
        print(f"{len(texts)} text getters read on their own: {len(same)} give the same text on both engines")
    if args.report:
        Path(args.report).write_text(json.dumps(sorted(passed)), encoding="utf-8")
    if args.output:
        # A hidden run that found one half of a pair on another entry has already said which half is wrong
        settled = Path(args.settled).read_text(encoding="utf-8").splitlines() if args.settled else []
        explained = {line.split("\t")[0] for line in settled}
        lines = [f"{name}\t{plan.random_of[name]}" for real in disputed if not {real, twin(real)} & explained
                 for name in (real, twin(real))]
        lines += [f"{real}\t{plan.random_of[real]}" for real in apart]
        Path(args.output).write_text("\n".join(sorted(set(settled + lines))) + "\n", encoding="utf-8")
        print(f"wrote {args.output}")


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateJobObjectW.restype = wintypes.HANDLE
kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]


class BasicLimits(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", BasicLimits), ("IoInfo", ctypes.c_ulonglong * 6),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


def confine(process):
    """Caps the player's memory and ties its child processes to it. A wrong call can ask for any amount"""
    job = kernel32.CreateJobObjectW(None, None)
    limits = ExtendedLimits()
    limits.BasicLimitInformation.LimitFlags = 0x100 | 0x2000
    limits.ProcessMemoryLimit = MEMORY_LIMIT
    kernel32.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits))
    kernel32.AssignProcessToJobObject(job, int(process._handle))
    return job


class Shard:
    def __init__(self, folder, tag, first, end):
        self.tag, self.first, self.end = tag, first, end
        self.results = folder / f"icallprobe_results_{tag}.txt"
        self.resume = folder / f"icallprobe_resume_{tag}.txt"
        self.progress = folder / f"icallprobe_progress_{tag}.bin"
        self.log = folder / f"Player_{tag}.log"
        self.process = self.job = None
        self.done = first >= end
        self.size, self.quiet, self.stalls = -1, 0.0, Counter()


def run_named(folder, script, label, shards, budget):
    """Runs a script that only calls named icalls the way they are meant to be called.

    What ended a run full of wrong calls says nothing here, and a named icall can get the blame for the
    wrong call before it.
    """
    poison_file = Path(folder).resolve() / "icallprobe_poison.txt"
    learned = poison_file.read_text(encoding="ascii") if poison_file.exists() else ""
    poison_file.write_text("", encoding="ascii")
    try:
        return run_engine(folder, script, label, shards, budget)
    finally:
        poison_file.write_text(learned, encoding="ascii")


def run_engine(folder, script, label, shards, budget):
    """Runs a script to its end on several players at once. A player that dies or hangs is started again
    past the call it was in, and that call is not made again by any of them"""
    folder = Path(folder).resolve()
    executable = next(path for path in folder.glob("*.exe") if "CrashHandler" not in path.name)
    (folder / "icallprobe_script.txt").write_text("\n".join(script.lines) + "\n", encoding="ascii")
    for stale in list(folder.glob("icallprobe_results_*")) + list(folder.glob("icallprobe_resume_*")) + list(folder.glob("icallprobe_progress_*")):
        stale.unlink()
    # What ended a run stays ruled out for later scripts on the same player
    poison_file = folder / "icallprobe_poison.txt"
    poison = {tuple(line.split("\t")) for line in poison_file.read_text(encoding="ascii").splitlines()} if poison_file.exists() else set()
    learned = len(poison)
    # Shards hold about the same number of calls, because one experiment can be thousands of them
    starts, total = [0], sum(len(labels) + 2 for _, _, _, labels in script.experiments)
    spent = 0
    for number, (_, _, _, labels) in enumerate(script.experiments):
        spent += len(labels) + 2
        if spent >= total * len(starts) / shards and number + 1 < len(script.experiments):
            starts.append(number + 1)
    bounds = starts + [len(script.experiments)]
    running = [Shard(folder, f"{label}{k}", bounds[k], bounds[k + 1]) for k in range(len(starts))]
    runs = ended = skipped = 0
    began = time.time()
    while not all(shard.done for shard in running):
        for shard in list(running):
            if shard.done:
                continue
            if shard.process is None:
                shard.resume.write_text(f"{shard.first} {shard.end} {budget}\n", encoding="ascii")
                shard.process = subprocess.Popen([str(executable), "-batchmode", "-nographics", "-logFile", str(shard.log)],
                                                 cwd=folder, env=dict(os.environ, ICALLPROBE_TAG=shard.tag))
                shard.job = confine(shard.process)
                shard.size, shard.quiet = -1, time.time()
                runs += 1
                continue
            now = shard.results.stat().st_size if shard.results.exists() else 0
            if now != shard.size:
                shard.size, shard.quiet = now, time.time()
            hung = time.time() - shard.quiet > QUIET_SECONDS
            if shard.process.poll() is None and not hung:
                continue
            if hung:
                shard.process.kill()
            shard.process.wait()
            kernel32.CloseHandle(shard.job)
            shard.process = None
            state, at = "", -1
            if shard.results.exists():
                with open(shard.results, "rb") as f:
                    f.seek(max(0, shard.results.stat().st_size - 4096))
                    tail = f.read().decode("ascii", "replace").splitlines()
                if tail and tail[-1] == "E":
                    state = "E"
                elif tail and tail[-1].startswith("Q\t"):
                    state, at = "Q", int(tail[-1][2:])
            if state == "E":
                shard.done = True
            elif state == "Q":
                shard.first = at
            else:
                ended += 1
                experiment, call = struct.unpack("<qi", shard.progress.read_bytes()[:12]) if shard.progress.exists() else (-1, -1)
                if experiment < shard.first:
                    shard.stalls["start"] += 1
                    if shard.stalls["start"] > 4:
                        raise SystemExit(f"{label}: the player dies before the script starts, see {shard.log}")
                    continue
                culprit = script.call(experiment, call) if call >= 0 else None
                if culprit and culprit not in poison:
                    poison.add(culprit)
                    # A function that ends the run on two kinds of object is not worth a third
                    if sum(1 for entry in poison if entry[0] == culprit[0]) >= 2:
                        poison.add((culprit[0], "*", "*"))
                    poison_file.write_text("".join("\t".join(entry) + "\n" for entry in sorted(poison)), encoding="ascii")
                    shard.first = experiment
                else:
                    # It died outside a call, or in one that was already ruled out
                    shard.stalls[experiment] += 1
                    shard.first = experiment if shard.stalls[experiment] < 2 and not culprit else experiment + 1
                    skipped += shard.first > experiment
                if shard.first >= shard.end:
                    shard.done = True
                    continue
                # Players with nothing left take over part of what a slow one still has to do
                idle = shards - sum(1 for other in running if not other.done)
                share = (shard.end - shard.first) // (idle + 1)
                for _ in range(idle if share >= 4 else 0):
                    running.append(Shard(folder, f"{label}{len(running)}", shard.end - share, shard.end))
                    shard.end -= share
        time.sleep(0.2)
    print(f"{label}: {len(script.experiments)} experiments in {runs} runs and {time.time() - began:.0f} s. "
          f"{ended} runs ended early, {len(poison) - learned} more calls ruled out, {skipped} experiments given up", flush=True)
    return read_results(running, script)


def read_results(shards, script):
    """The result lines of every experiment that ran to its end with its object made. A retried one counts once"""
    out = {}

    def close(current, lines):
        if current is None or "N\t0\t0" in lines:
            return
        calls = tuple(line for line in lines if line.startswith("C"))
        if len(calls) == len(script.experiments[current][3]):
            out[current] = calls

    for shard in shards:
        if not shard.results.exists():
            continue
        current, lines = None, []
        with open(shard.results, encoding="ascii", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("X\t"):
                    close(current, lines)
                    current, lines = int(line[2:]), []
                elif line.startswith(("Q", "E")):
                    close(current, lines)
                    current = None
                else:
                    lines.append(line)
        close(current, lines)
    return out


def trips(script, results):
    """{target: {names: result lines}} with one entry for every reader and writer that were tried together"""
    out = defaultdict(dict)
    for number, (meta, _, _, labels) in enumerate(script.experiments):
        result = results.get(number)
        if result is None:
            continue
        kind = meta[0]
        if kind == "alone":
            half = len(labels) // 2
            for position in range(half):
                out[kind, meta[1]][labels[position][1],] = (result[position], result[position + half])
            continue
        width = (len(labels) - 3) // 4
        writes = [result[width * (turn + 1) + turn] for turn in range(3)]
        for position in range(width):
            reads = [result[position + (width + 1) * turn] for turn in range(4)]
            trip = (reads[0], writes[0], reads[1], writes[1], reads[2], writes[2], reads[3])
            reader = labels[position][1]
            if kind == "get":
                out[kind, meta[1]][reader,] = trip
            elif kind == "set":
                out[kind, meta[1]][meta[2],] = trip
            else:
                out[kind, meta[1]][reader, meta[2]] = trip
    return out


def masked(shapes, struct_name, text):
    """A struct's bytes with each pointer in it reduced to set or not set. Addresses differ from run to run"""
    data = bytearray.fromhex(text)
    for offset, kind, width in shapes.layout(struct_name)[0]:
        if kind == "p" and offset + width <= len(data):
            data[offset:offset + width] = (b"\xff" if any(data[offset:offset + width]) else b"\x00") * width
    return data.hex()


def settle(shapes, value, result):
    """Result lines of a getter with the pointers inside its struct masked"""
    if value[0] != "s":
        return result
    return tuple(OK + "\t\t" + masked(shapes, value[1], line[len(OK) + 2:]) if line.startswith(OK + "\t\t") else line
                 for line in result)


def settle_call(shapes, parameters, returns, line, variant):
    """The result line of a method call with a returned pointer and the pointers in its structs masked.

    A struct the call was given and did not change reads "same", so that what went in does not count as
    something that came out.
    """
    if not line.startswith(OK):
        return line
    fields = line.split("\t")[2:]
    if returns and returns[0] == "p" and fields:
        fields[0] = "set" if fields[0].strip("0") else "null"
    structs = [parameter for parameter in parameters if parameter[0] in "rq"]
    for position, (kind, struct_name) in enumerate(structs, start=1):
        if position >= len(fields):
            break
        if kind == "q" and fields[position] == value_bytes(shapes, ("s", struct_name), variant):
            fields[position] = "same"
        else:
            fields[position] = masked(shapes, struct_name, fields[position])
    return "\t".join([OK] + fields)


def call_op(shapes, function, own, parameters, returns, variant):
    """A method call with every argument a fixed value. The variant picks which values"""
    tokens = ["C", str(function), "v" if not returns else "i8" if returns[0] == "p" else f"{returns[0]}{returns[1]}"] + self_tokens(own)
    for parameter in parameters:
        if parameter[0] == "r":
            tokens.append(f"r{shapes.layout(parameter[1])[1]}")
        elif parameter[0] == "q":
            tokens.append("q" + value_bytes(shapes, ("s", parameter[1]), variant))
        elif parameter[0] == "f":
            tokens.append(value_token(shapes, parameter, variant))
        else:
            tokens.append(f"i{(1, 0)[variant] if parameter[1] == 1 else (0, 1)[variant]:x}")
    return "\t".join(tokens)


def watchers(plan, own, cls):
    """The named getters that can show what a call did to an object, or to the statics of one class"""
    shapes, out = plan.shapes, []
    for real in sorted(plan.random_of):
        shape = shapes.shape(real)
        if not shape or shape[1] != "get" or plan.avoid(real):
            continue
        theirs = shape[0]
        if own[0] is None:
            fits = theirs[0] is None and real.split("::")[0] == cls
        else:
            fits = theirs[0] == own[0] and shapes.is_a(instance(own), theirs[1])
        if fits:
            out.append((real, shape[2]))
    return out[:WATCHERS]


def effect_groups(plan):
    """The unnamed plain value icalls, grouped by where they could be and how they are called"""
    shapes = plan.shapes
    denied = {key for key, reals in plan.reals.items() if any(DENY.search(real) for real in reals)}
    groups = defaultdict(list)
    for real, key in sorted(plan.key.items()):
        shape = shapes.method(real)
        if not shape or any(other[1] == key[1] and set(other[0]) & set(key[0]) for other in denied):
            continue
        own, parameters, returns = shape
        groups[key, own, parameters, returns, real.split("::")[0] if own[0] is None else None].append(real)
    return groups


def build_effects(plan, stock, only=None):
    """Every candidate of every group called once with each set of values, between two readings of the
    named getters. With `only` it is the named icalls themselves that are called, each under its own name"""
    shapes, script = plan.shapes, Script()
    registered = (lambda real: real) if stock else plan.random_of.get
    if only is None:
        groups = effect_groups(plan)
    else:
        groups = defaultdict(list)
        for real in only:
            own, parameters, returns = shapes.method(real)
            groups[real, own, parameters, returns, real.split("::")[0] if own[0] is None else None].append(real)
    for static in (False, True):
        # Two readings with no call between them show which getters move on their own
        for own, cls in sorted({(group[1], group[4]) for group in groups}, key=str):
            if (own[0] is None) == static:
                idle = [(("r", real), read_op(shapes, script.function(registered(real)), own, value))
                        for real, value in watchers(plan, own, cls)]
                for attempt in range(2):
                    script.experiment(("idle", (own, cls), attempt), instance(own), idle + idle)
        for group, reals in sorted(groups.items(), key=str):
            key, own, parameters, returns, cls = group
            if (own[0] is None) != static:
                continue
            arguments = len(parameters) + (1 if own[0] else 0)
            if only is not None:
                names = [registered(key)]
            else:
                names = [name for name, arity in plan.universe(key, own, stock) if arity == arguments or (arity is None and not stock)]
            watching = [(("r", real), read_op(shapes, script.function(registered(real)), own, value))
                        for real, value in watchers(plan, own, cls) if real not in reals]
            for name in names:
                for variant in range(2):
                    for attempt in range(2 if only is not None else 1):
                        call = (("c", name), call_op(shapes, script.function(name), own, parameters, returns, variant))
                        script.experiment(("fx", group, name, variant, attempt), instance(own), watching + [call] + watching)
    return script


def effects(plan, script, results):
    """({group: {name: what the call gave and which getters it changed, for both sets of values}},
    {(self, class): the getters that changed with no call made})"""
    shapes = plan.shapes
    seen = defaultdict(lambda: defaultdict(dict))
    restless = defaultdict(set)
    fresh, moved, calls = defaultdict(dict), defaultdict(Counter), Counter()
    for number, (meta, _, _, labels) in enumerate(script.experiments):
        result = results.get(number)
        if meta[0] != "idle":
            # A getter that changes whatever is called is giving back leftovers, not a property
            if result is not None:
                kind, width = (meta[1][1], meta[1][4]), (len(labels) - 1) // 2
                calls[kind] += 1
                moved[kind].update(labels[position][1] for position in range(width) if result[position] != result[position + width + 1])
            continue
        own, cls = meta[1]
        values, half = dict(watchers(plan, own, cls)), len(labels) // 2
        for position in range(half):
            real = labels[position][1]
            pair = [settle(shapes, values[real], (result[at],))[0] for at in (position, position + half)] if result else ["", "?"]
            # Two new objects that read differently make the reading useless as well
            if pair[0] != pair[1] or not pair[0].startswith(OK) or fresh[own, cls].setdefault(real, pair[0]) != pair[0]:
                restless[own, cls].add(real)
    for kind, count in calls.items():
        if count >= 8:
            restless[kind] |= {real for real, times in moved[kind].items() if times > count / 4}
    for number, (meta, _, _, labels) in enumerate(script.experiments):
        result = results.get(number)
        if meta[0] == "idle" or result is None:
            continue
        _, group, name, variant, attempt = meta
        _, own, parameters, returns, cls = group
        width = (len(labels) - 1) // 2
        values = dict(watchers(plan, own, cls))
        changed = []
        for position in range(width):
            real = labels[position][1]
            if real in restless[own, cls]:
                continue
            before, after = (settle(shapes, values[real], (result[at],))[0] for at in (position, position + width + 1))
            if before != after and before.startswith(OK) and after.startswith(OK):
                # What a static held before the call depends on every call made earlier
                changed.append((real, after) if own[0] is None else (real, before, after))
        seen[group][name][variant, attempt] = (settle_call(shapes, parameters, returns, result[width], variant), tuple(changed))
    out = defaultdict(dict)
    for group, names in seen.items():
        for name, answers in names.items():
            first = tuple(answers.get((variant, 0)) for variant in range(2))
            again = tuple(answers.get((variant, 1), first[variant]) for variant in range(2))
            # Two objects that answer differently say nothing about which icall this is
            if None not in first and first == again and all(answer[0].startswith(OK) for answer in first):
                out[group][name] = first
    return dict(out), dict(restless)


def steady(answers, restless, others):
    """The answers of one engine without the getters that move on their own on either engine"""
    out = {}
    for group, names in answers.items():
        ignored = restless.get((group[1], group[4]), set()) | others.get((group[1], group[4]), set())
        out[group] = {name: tuple((line, tuple(change for change in changed if change[0] not in ignored)) for line, changed in answer)
                      for name, answer in names.items()}
    return out


def evidence(answer):
    """How much a method's answer says. A changed getter says most, a value that is not zero says something"""
    if any(changed for _, changed in answer):
        return "effect"
    given = [field for line, _ in answer for field in line.split("\t")[2:] if field not in ("same", "set", "null")]
    return "value" if any(field.strip("0") for field in given) else "nothing"


def match_effects(plan, stock, client):
    """(real, client name, evidence) for every method one client entry alone answers like"""
    named, groups = [], effect_groups(plan)
    stock, client = steady(stock[0], stock[1], client[1]), steady(client[0], client[1], stock[1])
    for group, mine in stock.items():
        theirs = client.get(group, {})
        for real, answer in mine.items():
            if real not in groups.get(group, ()) or evidence(answer) == "nothing":
                continue
            if sum(1 for other in mine.values() if other == answer) != 1:
                continue
            found = [name for name, other in theirs.items() if other == answer]
            if len(found) == 1:
                named.append((real, found[0], evidence(answer)))
    return named


def follows(result, static):
    """The readings and writes of a round trip that worked, or None. A static property has no fresh start to compare"""
    if any(not line.startswith(OK) for line in result):
        return None
    reads, writes = result[0::2], result[1::2]
    if len(set(reads[1:])) < 2:
        return None
    return reads[1:] if static else reads, writes


def match(plan, stock, client):
    """(real, client name, evidence) for every icall one client entry alone answers like"""
    named = []
    for target, mine in stock.items():
        kind, what = target
        own, _, value = plan.shapes.shape(what) if kind in ("get", "set") else (what[1], None, what[2])
        mine = {names: settle(plan.shapes, value, result) for names, result in mine.items()}
        theirs = {names: settle(plan.shapes, value, result) for names, result in client.get(target, {}).items()}
        static = own[0] is None
        if kind in ("get", "set"):
            wanted = [(what, (what,))]
        else:
            if kind == "pair":
                wanted = [(names[0], names) for names in mine if twin(names[0]) == names[1]]
            else:
                wanted = [(names[0], names) for names in mine if plan.shapes.shape(names[0]) == (what[1], "get", what[2])]
        for real, names in wanted:
            answer = mine.get(names)
            if answer is None:
                continue
            if kind == "alone":
                pattern = answer if answer[0] == answer[1] and answer[0].startswith(OK) else None
                same = lambda result: result == pattern
            else:
                pattern = follows(answer, static)
                same = lambda result: follows(result, static) == pattern
            if pattern is None or sum(1 for result in mine.values() if same(result)) != 1:
                continue
            found = [others for others, result in theirs.items() if same(result)]
            if len(found) != 1:
                continue
            named.append((real, found[0][0], kind))
            if kind == "pair":
                named.append((twin(real), found[0][1], kind))
    return named


def run(args):
    shapes = Shapes(args.signatures)
    plan = Plan(args.tables, shapes, args.holdout, args.fold)
    sides = {}
    for stock, folder in ((True, args.stock_folder), (False, args.client_folder)):
        label = "stock" if stock else "client"
        answers = Path(folder) / (f"answers_hidden{args.fold}.pickle" if args.holdout else "answers.pickle")
        if args.reuse and answers.exists():
            sides[stock] = pickle.loads(answers.read_bytes())
            continue
        sorting = build_sorting(plan, stock)
        print(f"{label}: {len(sorting.experiments)} calls to sort struct getters from setters", flush=True)
        readers = {} if args.plan_only else sorted_readers(plan, sorting, run_engine(folder, sorting, label, args.shards, args.budget))
        script = build_script(plan, stock, readers)
        kinds = Counter(meta[0] for meta, _, _, _ in script.experiments)
        print(f"{label}: experiments {dict(kinds)} with {sum(len(e[3]) for e in script.experiments)} calls", flush=True)
        if not args.plan_only:
            sides[stock] = trips(script, run_engine(folder, script, label, args.shards, args.budget))
            answers.write_bytes(pickle.dumps(sides[stock]))
    if not args.plan_only:
        report(plan, match(plan, sides[True], sides[False]), args)


def run_effects(args):
    """Names plain value methods by what they return and which named getters they change"""
    shapes = Shapes(args.signatures)
    plan = Plan(args.tables, shapes, args.holdout, args.fold, methods=True)
    sides = {}
    for stock, folder in ((True, args.stock_folder), (False, args.client_folder)):
        label = "stock" if stock else "client"
        answers = Path(folder) / (f"effects_hidden{args.fold}.pickle" if args.holdout else "effects.pickle")
        if args.reuse and answers.exists():
            sides[stock] = pickle.loads(answers.read_bytes())
            continue
        script = build_effects(plan, stock)
        print(f"{label}: {len(script.experiments)} experiments with {sum(len(e[3]) for e in script.experiments)} calls, "
              f"{len(script.names)} functions", flush=True)
        if not args.plan_only:
            sides[stock] = effects(plan, script, run_engine(folder, script, label, args.shards, args.budget))
            answers.write_bytes(pickle.dumps(sides[stock]))
    if not args.plan_only:
        report(plan, match_effects(plan, sides[True], sides[False]), args)


def report(plan, named, args):
    """Prints what a run named, checks the hidden names against the table and writes the rest out"""
    by_real, by_name = defaultdict(set), defaultdict(set)
    for real, name, _ in named:
        by_real[real].add(name)
        by_name[name].add(real)
    kept = [(real, name, kind) for real, name, kind in set(named) if len(by_real[real]) == 1 and len(by_name[name]) == 1]
    print(f"{len(plan.key)} unnamed stock icalls with {len(plan.hidden)} hidden for the check. {len(kept)} names, "
          f"{len(set(named)) - len(kept)} left out because two answers disagree, by evidence {dict(Counter(kind for _, _, kind in kept))}")
    for kind in sorted({kind for _, _, kind in kept}) if plan.hidden else ():
        checked = [(real, name) for real, name, k in kept if k == kind and real in plan.hidden]
        wrong = [(real, name) for real, name in checked if plan.hidden[real] != name and plan.func[plan.hidden[real]] != plan.func[name]]
        print(f"  {kind}: {len(checked)} hidden names recovered, {len(wrong)} on another entry than the table has")
        for real, name in wrong:
            print(f"    {real} answers on {name[:12]}, the table has {plan.hidden[real][:12]}")
        if args.disputed and wrong:
            with open(args.disputed, "a", encoding="utf-8") as f:
                f.writelines(f"{real}\t{plan.hidden[real]}\n" for real, _ in wrong)
    if args.output:
        icallalias.write_solved(args.output, plan.stamp, [(real, name) for real, name, _ in kept if real not in plan.hidden])
    if args.report:
        Path(args.report).write_text(json.dumps(sorted(kept)), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    t = commands.add_parser("tables", help="collect the client's tables and known names")
    t.add_argument("player")
    t.add_argument("stock")
    t.add_argument("assembly")
    t.add_argument("names")
    t.add_argument("decompiled", help="the client's export from idaexport.py")
    t.add_argument("--profile")
    t.add_argument("--solved", action="append", default=[])
    t.add_argument("--without", help="names the audit found wrong, which then count as unnamed")
    t.add_argument("-o", "--output", required=True)
    t.set_defaults(run=tables)
    s = commands.add_parser("setup", help="prepare a folder to run each engine in")
    s.add_argument("build", help="the Builds folder of the Unity project")
    s.add_argument("probe", help="the probe's version.dll")
    s.add_argument("player", help="the client's UnityPlayer.dll")
    s.add_argument("tables")
    s.add_argument("exports", help="tools/exportmap's map of the client's il2cpp export names")
    s.add_argument("stock_folder")
    s.add_argument("client_folder")
    s.set_defaults(run=setup)
    r = commands.add_parser("run", help="run both engines and name what answers alike")
    r.add_argument("tables")
    r.add_argument("signatures")
    r.add_argument("stock_folder")
    r.add_argument("client_folder")
    r.add_argument("--holdout", action="store_true", help="hide a fifth of the known accessors and count how many come back right")
    r.add_argument("--fold", type=int, default=0, choices=range(5), help="which fifth to hide")
    r.add_argument("--plan-only", action="store_true")
    r.add_argument("--reuse", action="store_true", help="match again on the answers the last run kept")
    r.add_argument("--disputed", help="with --holdout, a file that collects the table's names found on another entry")
    r.add_argument("--shards", type=int, default=6)
    r.add_argument("--budget", type=int, default=20000)
    r.add_argument("--report")
    r.add_argument("-o", "--output")
    r.set_defaults(run=run)
    e = commands.add_parser("effects", help="the same for methods that take plain values")
    for name in ("tables", "signatures", "stock_folder", "client_folder"):
        e.add_argument(name)
    e.add_argument("--holdout", action="store_true")
    e.add_argument("--fold", type=int, default=0, choices=range(5))
    e.add_argument("--plan-only", action="store_true")
    e.add_argument("--reuse", action="store_true")
    e.add_argument("--disputed")
    e.add_argument("--shards", type=int, default=6)
    e.add_argument("--budget", type=int, default=20000)
    e.add_argument("--report")
    e.add_argument("-o", "--output")
    e.set_defaults(run=run_effects)
    a = commands.add_parser("audit", help="check every named getter and setter pair against the stock player")
    a.add_argument("tables")
    a.add_argument("signatures")
    a.add_argument("stock_folder")
    a.add_argument("client_folder")
    a.add_argument("--shards", type=int, default=6)
    a.add_argument("--budget", type=int, default=20000)
    a.add_argument("--settled", help="the file the hidden runs collected with --disputed")
    a.add_argument("--methods", action="append", default=[], help="a table whose names are also called one by one")
    a.add_argument("--report", help="where to list the names that passed a check")
    a.add_argument("-o", "--output", help="every name to leave out of the table")
    a.set_defaults(run=audit)
    args = parser.parse_args()
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
