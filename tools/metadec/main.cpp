#define _CRT_SECURE_NO_WARNINGS
// metadec unpacks EFT's global-metadata.dat into a standard il2cpp v31 image.
//
//   metadec <global-metadata.dat> [-o v31.dat] [-d out.delta] [-g GameAssembly.dll] [--report] [--locate]
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#ifdef _WIN32
#include <process.h>
#endif

#include "../../src/gareg.h"
#include "../../src/metacrypto.h"
#include "../../src/pe.h"
#include "../../src/v31.h"
#include "finders.h"

namespace {

// v31 section order. Index is the header slot; the pair for slot i lives at 8 + i*8.
const char* kSectionNames[31] = {
    "stringLiteral", "stringLiteralData", "string", "events", "properties", "methods",
    "parameterDefaultValues", "fieldDefaultValues", "fieldAndParameterDefaultValueData",
    "fieldMarshaledSizes", "parameters", "fields", "genericParameters",
    "genericParameterConstraints", "genericContainers", "nestedTypes", "interfaces",
    "vtableMethods", "interfaceOffsets", "typeDefinitions", "images", "assemblies",
    "fieldRefs", "referencedAssemblies", "attributeData", "attributeDataRange",
    "unresolvedIndirectCallParameterTypes", "unresolvedIndirectCallParameterRanges",
    "windowsRuntimeTypeNames", "windowsRuntimeStrings", "exportedTypeDefinitions",
};

struct Pair {
    int      slot;
    uint32_t offset;
    uint32_t size;
};

void logline(const char* s) { printf("  %s\n", s); }

bool read_file(const char* path, std::vector<uint8_t>& out) {
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    fseek(f, 0, SEEK_END);
    const long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    out.resize((size_t)(n < 0 ? 0 : n));
    const bool ok = n > 0 && fread(out.data(), 1, (size_t)n, f) == (size_t)n;
    fclose(f);
    return ok;
}

bool write_file(const char* path, const std::vector<uint8_t>& d) {
    FILE* f = fopen(path, "wb");
    if (!f) return false;
    const bool ok = fwrite(d.data(), 1, d.size(), f) == d.size();
    fclose(f);
    return ok;
}

inline uint32_t rd32(const std::vector<uint8_t>& b, size_t o) {
    uint32_t v;
    memcpy(&v, b.data() + o, 4);
    return v;
}

// The packer keeps a leading run of pairs as (size, offset) with offsets biased by g_C. The
// key blob overwrites the rest, so the run ends at the first pair that is not a span in the file.
std::vector<Pair> read_pairs(const std::vector<uint8_t>& b, uint32_t g_C) {
    std::vector<Pair> out;
    const uint32_t n = (uint32_t)b.size();
    for (int slot = 0; slot < 31; ++slot) {
        const size_t o = 8 + (size_t)slot * 8;
        const uint32_t size = rd32(b, o);
        const uint32_t raw  = rd32(b, o + 4);
        if (raw < g_C) break;
        const uint32_t offset = raw - g_C;
        if (size == 0 || offset >= n || (uint64_t)offset + size > n) break;
        out.push_back({slot, offset, size});
    }
    return out;
}

void report(const std::vector<uint8_t>& b, uint32_t g_C, const char* ga_path) {
    const uint32_t n = (uint32_t)b.size();
    std::vector<Pair> pairs = read_pairs(b, g_C);

    printf("\n  section pairs recovered from the header (stored size,offset; offsets biased by g_C=0x%X)\n\n",
           g_C);
    printf("    %-3s %-36s %10s %10s %10s\n", "#", "name", "offset", "size", "end");
    std::vector<Pair> sorted = pairs;
    std::sort(sorted.begin(), sorted.end(),
              [](const Pair& a, const Pair& c) { return a.offset < c.offset; });
    for (size_t i = 0; i < sorted.size(); ++i) {
        const Pair& p = sorted[i];
        printf("    %-3d %-36s %10u %10u %10u\n", p.slot, kSectionNames[p.slot], p.offset,
               p.size, p.offset + p.size);
    }

    uint64_t covered = 0;
    for (size_t i = 0; i < pairs.size(); ++i) covered += pairs[i].size;
    printf("\n    %zu/31 pairs present, %llu/%u bytes covered (%.1f%%)\n", pairs.size(),
           (unsigned long long)covered, n, 100.0 * (double)covered / (double)n);

    // The missing sections tile these holes exactly.
    printf("\n  holes the %zu missing sections must fill:\n\n", 31 - pairs.size());
    printf("    %10s %10s %12s\n", "start", "end", "bytes");
    uint32_t cursor = 0;
    uint64_t hole_total = 0;
    int      holes = 0;
    for (size_t i = 0; i < sorted.size(); ++i) {
        const Pair& p = sorted[i];
        if (p.offset > cursor) {
            printf("    %10u %10u %12u\n", cursor, p.offset, p.offset - cursor);
            hole_total += p.offset - cursor;
            ++holes;
        }
        if (p.offset + p.size > cursor) cursor = p.offset + p.size;
    }
    if (cursor < n) {
        printf("    %10u %10u %12u\n", cursor, n, n - cursor);
        hole_total += n - cursor;
        ++holes;
    }
    printf("\n    %d holes, %llu bytes total\n", holes, (unsigned long long)hole_total);

    if (!ga_path) {
        printf("\n  (pass -g GameAssembly.dll for the anchors that bound the missing sections)\n");
        return;
    }

    std::vector<uint8_t> g;
    if (!read_file(ga_path, g)) {
        printf("\n  cannot read %s\n", ga_path);
        return;
    }
    pe::Image img;
    if (!pe::parse(img, g.data(), g.size(), false)) {
        printf("\n  %s is not a PE image\n", ga_path);
        return;
    }
    printf("\n  anchors from GameAssembly.dll:\n");
    const gareg::Anchors a = gareg::find(img);
    if (!a.ok) {
        printf("    metadata registration NOT located\n");
        return;
    }
    printf("    Il2CppMetadataRegistration @ VA 0x%llX\n", (unsigned long long)a.registration_va);
    printf("    typesCount              = %lld\n", (long long)a.types_count);
    printf("    typeDefinition count    = %lld\n", (long long)a.typedef_count);
    printf("    => typeDefinitions size = %lld bytes (count * 0x%X)\n",
           (long long)a.typedefs_size(), gareg::kTypeDefSize);

    const int64_t td = a.typedefs_size();
    printf("\n    holes large enough to hold typeDefinitions (>= %lld bytes):\n", (long long)td);
    cursor = 0;
    for (size_t i = 0; i < sorted.size(); ++i) {
        const Pair& p = sorted[i];
        if (p.offset > cursor && (int64_t)(p.offset - cursor) >= td)
            printf("      %u..%u  (%u bytes, %lld spare)\n", cursor, p.offset,
                   p.offset - cursor, (long long)(p.offset - cursor - td));
        if (p.offset + p.size > cursor) cursor = p.offset + p.size;
    }
    if (cursor < n && (int64_t)(n - cursor) >= td)
        printf("      %u..%u  (%u bytes, %lld spare)\n", cursor, n, n - cursor,
               (long long)(n - cursor - td));
}

// Resolved section tables, keyed on rawkey so another build is refused instead of mis-emitted.
// README.md records how each entry was measured.
struct KnownLayout {
    uint32_t rawkey;
    uint32_t typedef_count;
    uint32_t off[31];
    uint32_t size[31];
};

const KnownLayout kKnown[] = {{
    0x570676A4, 31282,
    {      140, 25061380, 21011092,   964560,   258580,  3301264, 10812376, 19929704,
       1005576, 10881712, 11194620, 17979004, 11019184, 13656516, 19747984, 20300552,
      11147184, 26103288, 27512592, 15226188, 24994308, 19831824, 11142000, 24991108,
      13675268, 20347748, 19841168, 25000148,        0,        0,        0},
    {   258440,  1041906,  3980016,    41016,   705980,  7511112,    69336,   370848,
       2295688,   137472,  2461896,  1768980,   122816,    18752,    83840,    47196,
         47436,  1409304,   263960,  2752816,     5840,     9344,     5184,     3200,
       1550920,   663344,    88536,    61232,        0,        0,        0},
}};

#ifdef _WIN32
const char* kHdiffzName = "hdiffz.exe";
#else
const char* kHdiffzName = "hdiffz.elf";
#endif

std::string beside_self(const char* self, const char* leaf) {
    std::string dir(self);
    const size_t cut = dir.find_last_of("\\/");
    return cut == std::string::npos ? std::string(leaf) : dir.substr(0, cut + 1) + leaf;
}

std::string quoted(const char* s) { return std::string("\"") + s + "\""; }

// The delta the launcher applies to a stock file. Same hdiffz flags as the 4.x assembly tool.
int make_delta(const char* hdiffz, const char* packed, const char* image, const char* delta) {
#ifdef _WIN32
    return (int)_spawnl(_P_WAIT, hdiffz, quoted(hdiffz).c_str(), "-s-64", "-c-zstd-21-24", "-d",
                        quoted(packed).c_str(), quoted(image).c_str(), quoted(delta).c_str(), nullptr);
#else
    const std::string cmd = quoted(hdiffz) + " -s-64 -c-zstd-21-24 -d " + quoted(packed) + " " +
                            quoted(image) + " " + quoted(delta);
    return system(cmd.c_str());
#endif
}

bool build_layout(uint32_t rawkey, v31::Layout& out) {
    for (size_t k = 0; k < sizeof kKnown / sizeof kKnown[0]; ++k) {
        if (kKnown[k].rawkey != rawkey) continue;
        for (int i = 0; i < 31; ++i) {
            out.section[i].offset = kKnown[k].off[i];
            out.section[i].size   = kKnown[k].size[i];
        }
        out.typedef_count = kKnown[k].typedef_count;
        out.ok = true;
        return true;
    }
    return false;
}

}  // namespace

// Pointed at a packed file, metadec writes the v31 image and the launcher delta beside it. The input is never modified. --report and --locate only analyse.
int main(int argc, char** argv) {
    const char* in  = nullptr;
    const char* ga  = nullptr;
    std::string out, delta;
    std::string hdiffz = beside_self(argv[0], kHdiffzName);
    bool        want_report = false;
    bool        want_locate = false;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "-o") && i + 1 < argc)      out = argv[++i];
        else if (!strcmp(argv[i], "-g") && i + 1 < argc) ga = argv[++i];
        else if (!strcmp(argv[i], "-d") && i + 1 < argc) delta = argv[++i];
        else if (!strcmp(argv[i], "--hdiffz") && i + 1 < argc) hdiffz = argv[++i];
        else if (!strcmp(argv[i], "--report"))           want_report = true;
        else if (!strcmp(argv[i], "--locate"))           want_locate = true;
        else if (argv[i][0] != '-')                      in = argv[i];
    }
    if (!in) {
        fprintf(stderr,
                "usage: metadec <global-metadata.dat> [-o v31.dat] [-d out.delta] "
                "[--hdiffz path] [-g GameAssembly.dll] [--report] [--locate]\n");
        return 2;
    }
    if (!want_report && !want_locate) {
        if (out.empty())   out = beside_self(in, "global-metadata.v31.dat");
        if (delta.empty()) delta = beside_self(in, "global-metadata.dat.delta");
    }

    std::vector<uint8_t> buf;
    if (!read_file(in, buf)) {
        fprintf(stderr, "cannot read %s\n", in);
        return 1;
    }
    printf("input   %s (%zu bytes)\n", in, buf.size());
    if (buf.size() >= 8 && rd32(buf, 0) == meta::V31_SANITY) {
        fprintf(stderr, "%s is already a v31 image\n", in);
        return 1;
    }

    meta::Decoded d;
    if (!meta::decode(buf, d, logline)) {
        fprintf(stderr, "not a recognised metadata container\n");
        return 1;
    }

    size_t obj = 0, csharp = 0;
    for (size_t i = meta::HEADER; i + 15 < buf.size(); ++i) {
        if (!obj && !memcmp(buf.data() + i, "System.Object", 13)) obj = i;
        if (!csharp && !memcmp(buf.data() + i, "Assembly-CSharp", 15)) csharp = i;
        if (obj && csharp) break;
    }
    printf("  sanity: System.Object@%zu  Assembly-CSharp@%zu  -> %s\n", obj, csharp,
           (obj && csharp) ? "body decoded" : "DECODE FAILED");
    if (!obj || !csharp) return 1;

    if (want_report) report(buf, d.g_C, ga);

    if (want_locate) {
        const int64_t TD_OFF = 15226188, TD_N = 31282;
        finders::Body bd{buf.data(), (int64_t)buf.size()};
        std::vector<uint8_t> canon =
            finders::canonical_typedefs(bd, TD_OFF, TD_N, d.rawkey);

        // Placed section edges, used only to break ties.
        const int64_t placed[] = {140, 258580, 964560, 1005576, 3301264, 10812376, 10881712,
                                  11019184, 11142000, 11147184, 11194620, 13656516, 13675268,
                                  15226188, 17979004, 19747984, 19831824, 19929704, 20300552,
                                  20347748, 21011092, 24991108, 24994308};
        std::vector<int64_t> edges(placed, placed + sizeof placed / sizeof placed[0]);

        printf("\n  targeted locators\n");
        const int64_t vt = finders::find_vtable(bd, TD_N, 1409304, edges);
        printf("    vtableMethods    -> %lld\n", (long long)vt);
        const int64_t nt = finders::find_nested(bd, canon, TD_N, 47196);
        printf("    nestedTypes      -> %lld\n", (long long)nt);
        const int64_t io = 27512592;
        const int64_t itf = finders::find_interfaces(bd, canon, TD_N, 47436, io, 263960);
        printf("    interfaces       -> %lld  (interfaceOffsets assumed %lld)\n",
               (long long)itf, (long long)io);
    }

    if (out.empty()) return 0;

    v31::Layout layout;
    if (!build_layout(d.rawkey, layout)) {
        fprintf(stderr,
                "\nno resolved section layout for rawkey 0x%08X (build %s).\n"
                "Run with --report and re-derive the table before emitting.\n",
                d.rawkey, d.version.c_str());
        return 1;
    }

    std::vector<uint8_t> image;
    std::string          err;
    if (!v31::emit(buf, layout, d.rawkey, image, err)) {
        fprintf(stderr, "\nemit failed: %s\n", err.c_str());
        return 1;
    }
    if (!write_file(out.c_str(), image)) {
        fprintf(stderr, "cannot write %s\n", out.c_str());
        return 1;
    }
    printf("\noutput  %s (%zu bytes, v31 image for Cpp2IL and Il2CppInterop)\n", out.c_str(), image.size());
    printf("        31 sections relocated, %u typeDefinition records unpermuted\n",
           layout.section[19].size / v31::kTypeDefSize);

    if (!delta.empty()) {
        const int rc = make_delta(hdiffz.c_str(), in, out.c_str(), delta.c_str());
        if (rc != 0) {
            fprintf(stderr, "\nhdiffz failed (%d) using %s\n", rc, hdiffz.c_str());
            return 1;
        }
        printf("output  %s (launcher delta, packed to v31)\n", delta.c_str());
    }
    return 0;
}
