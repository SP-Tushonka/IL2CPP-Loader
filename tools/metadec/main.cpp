#define _CRT_SECURE_NO_WARNINGS
// metadec unpacks EFT's global-metadata.dat into a standard il2cpp v31 image.
//
//   metadec <global-metadata.dat> [-g GameAssembly.dll] [-o v31.dat] [-d out.delta] [--report] [--body decoded.dat]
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
#include "solver.h"

namespace {

void logline(const char* s) { printf("  %s\n", s); }

bool read_file(const char* path, std::vector<uint8_t>& out) {
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    fseek(f, 0, SEEK_END);
    const long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    out.resize((size_t)n);
    const bool ok = fread(out.data(), 1, (size_t)n, f) == (size_t)n;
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

bool file_exists(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");
    if (f) fclose(f);
    return f != nullptr;
}

std::string beside_self(const char* self, const char* leaf) {
    std::string dir(self);
    const size_t cut = dir.find_last_of("\\/");
    return cut == std::string::npos ? std::string(leaf) : dir.substr(0, cut + 1) + leaf;
}

// The metadata sits at <game>/EscapeFromTarkov_Data/il2cpp_data/Metadata, GameAssembly beside the game exe.
std::string game_assembly_beside(const char* metadata) {
    std::string p(metadata);
    for (int up = 0; up < 4; ++up) {
        const size_t cut = p.find_last_of("\\/");
        if (cut == std::string::npos) return "";
        p = p.substr(0, cut);
    }
    return p + "/GameAssembly.dll";
}

std::string quoted(const char* s) { return std::string("\"") + s + "\""; }

#ifdef _WIN32
const char* kHdiffzName = "hdiffz.exe";
#else
const char* kHdiffzName = "hdiffz.elf";
#endif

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

void report_pairs(const std::vector<uint8_t>& b, uint32_t g_C) {
    const uint32_t n = (uint32_t)b.size();
    std::vector<solver::Span> pairs = solver::header_pairs(b, g_C);
    std::sort(pairs.begin(), pairs.end(), [](const solver::Span& x, const solver::Span& y) { return x.offset < y.offset; });

    printf("\n  %zu section pairs kept in the header (offsets unbiased by g_C=0x%X)\n\n", pairs.size(), g_C);
    printf("    %10s %10s %10s\n", "offset", "size", "end");
    uint64_t covered = 0;
    for (const solver::Span& p : pairs) {
        printf("    %10u %10u %10u\n", p.offset, p.size, p.offset + p.size);
        covered += p.size;
    }
    printf("\n    %llu/%u bytes covered (%.1f%%), the other %zu sections fill the holes\n",
           (unsigned long long)covered, n, 100.0 * (double)covered / (double)n, 31 - pairs.size());
}

void report_layout(const v31::Layout& layout, const std::vector<solver::Span>& slack) {
    printf("\n  solved layout\n\n");
    printf("    %-3s %-38s %10s %10s\n", "#", "section", "offset", "size");
    std::vector<int> order(31);
    for (int i = 0; i < 31; ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](int x, int y) { return layout.section[x].offset < layout.section[y].offset; });
    for (int i : order) {
        if (!layout.section[i].size) continue;
        printf("    %-3d %-38s %10u %10u\n", i, v31::kSectionNames[i], layout.section[i].offset, layout.section[i].size);
    }
    for (int i = 0; i < 31; ++i)
        if (!layout.section[i].size) printf("    %-3d %-38s %10s %10s\n", i, v31::kSectionNames[i], "-", "0");
    printf("\n  bytes no section claims:");
    for (const solver::Span& s : slack) printf(" %u+%u", s.offset, s.size);
    printf("\n");
}

}  // namespace

// Pointed at a packed file, metadec writes the v31 image and the launcher delta beside it. The
// input is never modified. --report only analyses.
int main(int argc, char** argv) {
    const char* in = nullptr;
    std::string ga, out, delta, body;
    std::string hdiffz = beside_self(argv[0], kHdiffzName);
    bool        want_report = false;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "-o") && i + 1 < argc)      out = argv[++i];
        else if (!strcmp(argv[i], "-g") && i + 1 < argc) ga = argv[++i];
        else if (!strcmp(argv[i], "-d") && i + 1 < argc) delta = argv[++i];
        else if (!strcmp(argv[i], "--hdiffz") && i + 1 < argc) hdiffz = argv[++i];
        else if (!strcmp(argv[i], "--report"))           want_report = true;
        else if (!strcmp(argv[i], "--body") && i + 1 < argc) body = argv[++i];
        else if (argv[i][0] != '-')                      in = argv[i];
    }
    if (!in) {
        fprintf(stderr,
                "usage: metadec <global-metadata.dat> [-g GameAssembly.dll] [-o v31.dat] [-d out.delta] "
                "[--hdiffz path] [--report] [--body decoded.dat]\n");
        return 2;
    }
    if (!want_report) {
        if (out.empty())   out = beside_self(in, "global-metadata.v31.dat");
        if (delta.empty()) delta = beside_self(in, "global-metadata.dat.delta");
    }
    if (ga.empty()) ga = game_assembly_beside(in);

    std::vector<uint8_t> buf;
    if (!read_file(in, buf)) {
        fprintf(stderr, "cannot read %s\n", in);
        return 1;
    }
    printf("input   %s (%zu bytes)\n", in, buf.size());
    if (buf.size() >= 8 && pe::rd32(buf.data(), 0) == meta::V31_SANITY) {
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

    if (!body.empty()) {
        if (!write_file(body.c_str(), buf)) {
            fprintf(stderr, "cannot write %s\n", body.c_str());
            return 1;
        }
        printf("output  %s (decoded body, sections still in packed order)\n", body.c_str());
    }

    if (want_report) report_pairs(buf, d.g_C);

    // The typedef and type counts come from GameAssembly, everything else from the body.
    std::vector<uint8_t> g;
    if (ga.empty() || !file_exists(ga) || !read_file(ga.c_str(), g)) {
        fprintf(stderr, "\nGameAssembly.dll not found, pass -g <path> (looked for %s)\n", ga.c_str());
        return 1;
    }
    pe::Image img;
    if (!pe::parse(img, g.data(), g.size(), false)) {
        fprintf(stderr, "\n%s is not a PE image\n", ga.c_str());
        return 1;
    }
    const gareg::Anchors a = gareg::find(img);
    if (!a.ok) {
        fprintf(stderr, "\nIl2CppMetadataRegistration not located in %s\n", ga.c_str());
        return 1;
    }
    printf("\n  anchors: %s\n", ga.c_str());
    printf("    Il2CppMetadataRegistration @ VA 0x%llX, typesCount %lld, typeDefinitions %lld\n",
           (unsigned long long)a.registration_va, (long long)a.types_count, (long long)a.typedef_count);

    printf("\n  placing sections\n");
    solver::Input si;
    si.body = &buf;
    si.rawkey = d.rawkey;
    si.g_C = d.g_C;
    si.td_count = a.typedef_count;
    si.types_count = a.types_count;
    v31::Layout layout;
    std::vector<solver::Span> slack;
    const bool solved = solver::solve(si, layout, slack, logline);
    if (want_report) report_layout(layout, slack);
    if (!solved) {
        fprintf(stderr, "\nlayout not fully resolved for build %s (rawkey 0x%08X), nothing emitted\n",
                d.version.c_str(), d.rawkey);
        return 1;
    }
    if (want_report) return 0;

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
