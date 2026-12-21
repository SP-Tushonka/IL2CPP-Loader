"""How each engine icall is called, from the signatures sigdump.cs writes"""
import json
from pathlib import Path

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


def instance(own):
    """The class an icall's object is, or the class it is tested on when the engine cannot create that one"""
    return CONCRETE.get(own[1], own[1]) if own[0] else None


def parameters_of(shapes, real):
    """(self, parameters) of any icall. A parameter is a scalar, a struct, a text, a zeroed buffer or an object"""
    if real not in shapes.icalls:
        return (None, None), ()
    own, takes = shapes.owner(real)
    wrapper = (shapes.icalls[real].get("wrapper") or {}).get("takes") or []
    declared = wrapper if len(wrapper) == len(takes) else [None] * len(takes)
    out = []
    for taken, meant in zip(takes, declared):
        if shapes.scalar(taken):
            out.append(shapes.scalar(taken))
        elif taken == SPAN + "&":
            out.append(("t", 16))
        elif taken.endswith("&") and shapes.layout(taken[:-1]):
            out.append(("q", taken[:-1]))
        elif taken in POINTERS and meant and shapes.is_a(meant, "UnityEngine.Object"):
            out.append(("p", CONCRETE.get(meant, meant)))
        elif shapes.is_a(taken, "UnityEngine.Object"):
            out.append(("o", CONCRETE.get(taken, taken)))
        elif taken.endswith("&") or taken.endswith("*") or taken in POINTERS:
            out.append(("z", 0))
        else:
            out.append(("n", 0))
    if own[0] == "?":
        own = ("z", own[1])
    return own, tuple(out)
