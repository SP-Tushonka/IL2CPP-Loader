# Writes a stock il2cpp v39 global-metadata.dat from Arena's finished loader buffer.
# arena_emit_v39.py <finished buffer> <out>
import struct
import sys

import numpy as np

NAMES = ("stringLiterals stringLiteralData strings events properties methods parameterDefaultValues "
         "fieldDefaultValues fieldAndParameterDefaultValueData fieldMarshaledSizes parameters fields "
         "genericParameters genericParameterConstraints genericContainers nestedTypes interfaces "
         "vtableMethods interfaceOffsets typeDefinitions images assemblies fieldRefs referencedAssemblies "
         "attributeData attributeDataRanges unresolvedIndirectCallParameterTypes "
         "unresolvedIndirectCallParameterRanges windowsRuntimeTypeNames windowsRuntimeStrings "
         "exportedTypeDefinitions").split()
TYPEDEFS = NAMES.index("typeDefinitions")
HEADER = 8 + 31 * 12

# Unity 6000.3 serialized Il2CppTypeDefinition order, each field as (offset in Arena's record, width).
TYPEDEF_FIELDS = [
    (20, 4), (10, 4), (78, 4), (54, 4), (6, 4), (76, 2), (0, 4),
    (42, 4), (62, 4), (16, 4), (38, 4), (28, 4), (24, 4), (50, 4), (68, 4),
    (74, 2), (4, 2), (66, 2), (34, 2), (72, 2), (14, 2), (36, 2), (32, 2),
    (58, 4), (46, 4),
]
RECORD = sum(w for _, w in TYPEDEF_FIELDS)


def main():
    raw = open(sys.argv[1], "rb").read()
    at = raw.find(struct.pack("<II", 3158722, 38521))
    base = at - 4 - TYPEDEFS * 12
    table = [struct.unpack_from("<iii", raw, base + k * 12) for k in range(31)]

    out = bytearray(HEADER)
    struct.pack_into("<Ii", out, 0, 0xFAB11BAF, 39)
    for k, (offset, size, count) in enumerate(table):
        while len(out) % 4:
            out.append(0)
        data = raw[offset:offset + size]
        if k == TYPEDEFS:
            assert size == count * RECORD
            rec = np.frombuffer(data, dtype=np.uint8).reshape(count, RECORD)
            data = np.concatenate([rec[:, o:o + w] for o, w in TYPEDEF_FIELDS], axis=1).tobytes()
        struct.pack_into("<iii", out, 8 + k * 12, len(out), size, count)
        out += data
    assert struct.unpack_from("<i", out, 8)[0] == HEADER
    open(sys.argv[2], "wb").write(out)
    print("wrote", sys.argv[2], len(out), "bytes")


main()
