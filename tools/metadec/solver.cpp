#include "solver.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <functional>
#include <set>

namespace solver {
namespace {

constexpr int kTypeDefSize = 0x58;
constexpr int kFields = v31::kTypeDefFields;

enum Sec {
    S_stringLiteral, S_stringLiteralData, S_string, S_events, S_properties, S_methods,
    S_parameterDefaultValues, S_fieldDefaultValues, S_fieldAndParameterDefaultValueData,
    S_fieldMarshaledSizes, S_parameters, S_fields, S_genericParameters,
    S_genericParameterConstraints, S_genericContainers, S_nestedTypes, S_interfaces,
    S_vtableMethods, S_interfaceOffsets, S_typeDefinitions, S_images, S_assemblies,
    S_fieldRefs, S_referencedAssemblies, S_attributeData, S_attributeDataRange,
    S_unresolvedIndirectCallParameterTypes, S_unresolvedIndirectCallParameterRanges,
    S_windowsRuntimeTypeNames, S_windowsRuntimeStrings, S_exportedTypeDefinitions,
};

struct Range {
    int64_t a, b;
};

class Solver {
public:
    Solver(const Input& in, void (*log)(const char*)) : in_(in), body_(*in.body), n_((int64_t)in.body->size()), log_(log) {
        spans_ = header_pairs(body_, in.g_C);
        std::sort(spans_.begin(), spans_.end(), [](const Span& x, const Span& y) { return x.offset < y.offset; });
        for (int i = 0; i < 31; ++i) placed_[i] = false;
        int32_t perm[kFields], canon[kFields];
        v31::field_offsets(in.rawkey, perm);
        v31::field_offsets_canonical(canon);
        for (int f = 0; f < kFields; ++f) { perm_[f] = perm[f]; canon_[f] = canon[f]; }
    }

    bool run(v31::Layout& out, std::vector<Span>& slack);

private:
    // ---- raw access
    uint32_t u32(int64_t o) const { uint32_t v; memcpy(&v, body_.data() + o, 4); return v; }
    int32_t  i32(int64_t o) const { int32_t v; memcpy(&v, body_.data() + o, 4); return v; }
    uint16_t u16(int64_t o) const { uint16_t v; memcpy(&v, body_.data() + o, 2); return v; }
    // Reads past the end answer zero so record prefilters can peek freely.
    uint32_t u32s(int64_t o) const { return o + 4 <= n_ ? u32(o) : 0; }
    int32_t  i32s(int64_t o) const { return o + 4 <= n_ ? i32(o) : 0; }

    void say(const char* fmt, ...) {
        char buf[512];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(buf, sizeof buf, fmt, ap);
        va_end(ap);
        if (log_) log_(buf);
    }

    void place(int s, int64_t off, int64_t size) {
        placed_[s] = true;
        off_[s] = off;
        size_[s] = size;
        say("  %-40s @ %10lld size %9lld", v31::kSectionNames[s], (long long)off, (long long)size);
    }

    bool is_placed_at(int64_t off) const {
        for (int i = 0; i < 31; ++i)
            if (placed_[i] && off_[i] == off) return true;
        return false;
    }

    // Free space: holes between header spans and placed sections, plus each unclaimed span.
    std::vector<Range> regions() const {
        std::vector<Range> used;
        for (int i = 0; i < 31; ++i)
            if (placed_[i]) used.push_back({off_[i], off_[i] + size_[i]});
        for (const Span& s : spans_) used.push_back({s.offset, (int64_t)s.offset + s.size});
        std::sort(used.begin(), used.end(), [](const Range& x, const Range& y) { return x.a < y.a; });
        std::vector<Range> out;
        int64_t cur = 0;
        for (const Range& r : used) {
            if (r.a > cur) out.push_back({cur, r.a});
            cur = std::max(cur, r.b);
        }
        if (cur < n_) out.push_back({cur, n_});
        for (const Span& s : spans_)
            if (!is_placed_at(s.offset)) out.push_back({s.offset, (int64_t)s.offset + s.size});
        std::sort(out.begin(), out.end(), [](const Range& x, const Range& y) { return x.a < y.a; });
        return out;
    }

    std::set<int64_t> boundaries() const {
        std::set<int64_t> b{0, n_};
        for (int i = 0; i < 31; ++i)
            if (placed_[i]) { b.insert(off_[i]); b.insert(off_[i] + size_[i]); }
        for (const Span& s : spans_) { b.insert(s.offset); b.insert((int64_t)s.offset + s.size); }
        return b;
    }

    using Pre = std::function<bool(int64_t)>;
    using Valid = std::function<bool(int64_t)>;

    // Every 4 aligned offset in free space where `valid` holds over `size` bytes. `pre` is a
    // cheap first-record test that thins the scan first.
    std::vector<int64_t> candidates(int64_t size, const Valid& valid, const Pre& pre) const {
        std::vector<int64_t> out;
        for (const Range& r : regions()) {
            const int64_t a = (r.a + 3) & ~3ll;
            for (int64_t off = a; off + size <= r.b; off += 4) {
                if (pre && !pre(off)) continue;
                if (valid(off)) out.push_back(off);
            }
        }
        return out;
    }

    // Place a fixed size section: one free span of that size, else the one validating window.
    // Sliding windows inside a table all validate, so only run starts count, and a run start on
    // a known boundary wins over one in the middle of free space.
    bool settle(int s, int64_t size, const Valid& valid, const Pre& pre, int width) {
        std::vector<int64_t> cands;
        for (const Span& sp : spans_)
            if ((int64_t)sp.size == size && !is_placed_at(sp.offset) && valid(sp.offset)) cands.push_back(sp.offset);
        if (cands.size() == 1) { place(s, cands[0], size); return true; }

        cands = candidates(size, valid, pre);
        std::set<int64_t> cset(cands.begin(), cands.end());
        std::vector<int64_t> starts;
        for (int64_t o : cands)
            if (!cset.count(o - width)) starts.push_back(o);
        if (starts.size() == 1) { place(s, starts[0], size); return true; }

        const std::set<int64_t> edges = boundaries();
        std::vector<int64_t> on_edge;
        for (int64_t o : starts)
            if (edges.count(o) || edges.count(o + size)) on_edge.push_back(o);
        if (on_edge.size() == 1) { place(s, on_edge[0], size); return true; }

        say("  %-40s unresolved, %zu run starts, %zu on edges", v31::kSectionNames[s], starts.size(), on_edge.size());
        return false;
    }

    // ---- typedefs
    std::vector<uint8_t> canonical_typedefs(int64_t off) const {
        std::vector<uint8_t> out((size_t)in_.td_count * kTypeDefSize);
        for (int64_t r = 0; r < in_.td_count; ++r) {
            const uint8_t* src = body_.data() + off + r * kTypeDefSize;
            uint8_t*       dst = out.data() + (size_t)r * kTypeDefSize;
            for (int f = 0; f < kFields; ++f) {
                const int w = (f >= 16 && f < 24) ? 2 : 4;
                memcpy(dst + canon_[f], src + perm_[f], (size_t)w);
            }
        }
        return out;
    }
    int32_t  tdi(int64_t r, int f) const { int32_t v; memcpy(&v, td_.data() + r * kTypeDefSize + canon_[f], 4); return v; }
    uint16_t tdu16(int64_t r, int f) const { uint16_t v; memcpy(&v, td_.data() + r * kTypeDefSize + canon_[f], 2); return v; }

    bool td_valid(int64_t off) const {
        int64_t byval = 0, parent = 0, tok = 0;
        for (int64_t r = 0; r < in_.td_count; ++r) {
            const uint8_t* rec = body_.data() + off + r * kTypeDefSize;
            int32_t b, p; uint32_t t;
            memcpy(&b, rec + perm_[2], 4);
            memcpy(&p, rec + perm_[4], 4);
            memcpy(&t, rec + perm_[25], 4);
            if (b >= 0 && b < in_.types_count) ++byval;
            if (p == -1 || (p >= 0 && p < in_.types_count)) ++parent;
            if ((t >> 24) == 2) ++tok;
        }
        const double n = (double)in_.td_count;
        return byval / n > 0.999 && parent / n > 0.999 && tok / n > 0.999;
    }

    int64_t max_start_count(int sf, int cf) const {
        int64_t best = 0;
        for (int64_t r = 0; r < in_.td_count; ++r) {
            const int32_t s = tdi(r, sf);
            if (s < 0) continue;
            best = std::max(best, (int64_t)s + tdu16(r, cf));
        }
        return best;
    }

    // ---- record validators
    // Tables whose records carry a metadata token: the high byte names the table.
    Valid token_table(int64_t n, int width, int tok_at, uint32_t tok_hi, int type_at) const {
        return [=](int64_t off) {
            int64_t ok = 0, tok = 0;
            for (int64_t r = 0; r < n; ++r) {
                const int64_t rec = off + r * width;
                if ((u32(rec + tok_at) >> 24) == tok_hi) ++tok;
                if (type_at < 0) { ++ok; continue; }
                const int32_t t = i32(rec + type_at);
                if (t >= 0 && t < in_.types_count) ++ok;
            }
            return tok / (double)n > 0.999 && ok / (double)n > 0.999;
        };
    }
    Pre token_pre(int width, int tok_at, uint32_t tok_hi) const {
        return [=](int64_t off) {
            return (u32s(off + tok_at) >> 24) == tok_hi && (u32s(off + width + tok_at) >> 24) == tok_hi;
        };
    }
    bool type_index(int64_t o) const { const uint32_t v = u32s(o); return v < (uint32_t)in_.types_count; }
    Valid type_array(int64_t n) const {
        return [=](int64_t off) {
            int64_t ok = 0;
            for (int64_t k = 0; k < n; ++k) if (type_index(off + k * 4)) ++ok;
            return ok / (double)n > 0.999;
        };
    }
    Pre type_pre() const {
        return [=](int64_t off) { return type_index(off) && type_index(off + 4) && type_index(off + 8); };
    }
    // Exported type definitions are distinct typedef indices, which zero padding never is
    Valid typedef_set(int64_t n) const {
        return [=](int64_t off) {
            if (n <= 0) return false;
            std::vector<uint32_t> seen;
            seen.reserve((size_t)n);
            for (int64_t k = 0; k < n; ++k) {
                const uint32_t v = u32(off + k * 4);
                if (v >= (uint32_t)in_.td_count) return false;
                seen.push_back(v);
            }
            std::sort(seen.begin(), seen.end());
            return std::adjacent_find(seen.begin(), seen.end()) == seen.end();
        };
    }
    Valid small_array(int64_t n, uint32_t limit) const {
        return [=](int64_t off) {
            for (int64_t k = 0; k < n; ++k) if (u32(off + k * 4) >= limit) return false;
            return true;
        };
    }
    Pre small_pre(uint32_t limit) const {
        return [=](int64_t off) { return u32s(off) < limit && u32s(off + 4) < limit && u32s(off + 8) < limit; };
    }

    // ---- chains: tables whose records link to the previous one
    struct Chain { int64_t off = -1, n = 0, extra = 0; };
    using Step = std::function<void(int64_t o, int64_t limit, int64_t& n, int64_t& extra)>;

    Chain longest_chain(const Step& step, int64_t min_n, const Pre& pre) const {
        Chain best;
        for (const Range& r : regions()) {
            const int64_t a = (r.a + 3) & ~3ll;
            for (int64_t o = a; o + 16 <= r.b; o += 4) {
                if (!pre(o)) continue;
                int64_t n = 0, extra = 0;
                step(o, r.b, n, extra);
                if (n >= min_n && n > best.n) best = {o, n, extra};
            }
        }
        return best;
    }

    bool fits(int64_t region, int64_t size) const { return size <= region && region <= size + 3; }

    bool solve_all();

    const Input&                in_;
    const std::vector<uint8_t>& body_;
    const int64_t               n_;
    void (*log_)(const char*);
    std::vector<Span>           spans_;
    bool                        placed_[31];
    int64_t                     off_[31] = {};
    int64_t                     size_[31] = {};
    int32_t                     perm_[kFields], canon_[kFields];
    std::vector<uint8_t>        td_;
};

bool Solver::solve_all() {
    const int64_t td_count = in_.td_count, types_count = in_.types_count;

    // typeDefinitions: an exact size span, else a hole edge, validated through the permutation
    const int64_t td_size = td_count * kTypeDefSize;
    {
        std::vector<int64_t> cands;
        for (const Span& sp : spans_)
            if ((int64_t)sp.size == td_size && td_valid(sp.offset)) cands.push_back(sp.offset);
        if (cands.empty())
            for (const Range& r : regions()) {
                if (r.b - r.a < td_size) continue;
                // A hole of exactly td_size has both its edges on the same offset
                for (int64_t o : {r.a, r.b - td_size})
                    if (o % 4 == 0 && td_valid(o) && std::find(cands.begin(), cands.end(), o) == cands.end()) cands.push_back(o);
            }
        if (cands.size() != 1) { say("  typeDefinitions unresolved, %zu candidates", cands.size()); return false; }
        place(S_typeDefinitions, cands[0], td_size);
    }
    td_ = canonical_typedefs(off_[S_typeDefinitions]);

    const int64_t methods_n = max_start_count(9, 16);
    const int64_t props_n   = max_start_count(11, 17);
    const int64_t fields_n  = max_start_count(8, 18);
    const int64_t events_n  = max_start_count(10, 19);
    const int64_t vtable_n  = max_start_count(14, 21);
    const int64_t ifaces_n  = max_start_count(13, 22);
    const int64_t ioff_n    = max_start_count(15, 23);
    int64_t nested_n = 0, containers_n = 0;
    for (int64_t r = 0; r < td_count; ++r) {
        nested_n += tdu16(r, 20);
        containers_n = std::max(containers_n, (int64_t)tdi(r, 6) + 1);
    }
    say("  counts: methods %lld fields %lld properties %lld events %lld nested %lld vtable %lld interfaces %lld interfaceOffsets %lld",
        (long long)methods_n, (long long)fields_n, (long long)props_n, (long long)events_n, (long long)nested_n,
        (long long)vtable_n, (long long)ifaces_n, (long long)ioff_n);

    if (!settle(S_methods, methods_n * 0x24, token_table(methods_n, 0x24, 24, 0x06, 8), token_pre(0x24, 24, 0x06), 0x24)) return false;
    int64_t params_n = 0;
    for (int64_t r = 0; r < methods_n; ++r) {
        const int64_t rec = off_[S_methods] + r * 0x24;
        const int32_t ps = i32(rec + 16);
        if (ps >= 0) params_n = std::max(params_n, (int64_t)ps + u16(rec + 34));
        containers_n = std::max(containers_n, (int64_t)i32(rec + 20) + 1);
    }

    if (!settle(S_fields, fields_n * 12, token_table(fields_n, 12, 8, 0x04, 4), token_pre(12, 8, 0x04), 12)) return false;
    if (!settle(S_properties, props_n * 20, token_table(props_n, 20, 16, 0x17, -1), token_pre(20, 16, 0x17), 20)) return false;
    if (!settle(S_events, events_n * 24, token_table(events_n, 24, 20, 0x14, 4), token_pre(24, 20, 0x14), 24)) return false;
    if (!settle(S_parameters, params_n * 12, token_table(params_n, 12, 4, 0x08, 8), token_pre(12, 4, 0x08), 12)) return false;

    // generic containers, then the parameters and constraints they count
    const Valid containers_valid = [=](int64_t off) {
        int64_t ok = 0;
        int32_t last = -1;
        for (int64_t r = 0; r < containers_n; ++r) {
            const int64_t rec = off + r * 16;
            const int32_t argc = i32(rec + 4), ism = i32(rec + 8), gps = i32(rec + 12);
            if (ism != 0 && ism != 1) return false;
            if (gps <= last) return false;
            last = gps;
            if (argc > 0 && argc < 64) ++ok;
        }
        return ok / (double)containers_n > 0.999;
    };
    const Pre containers_pre = [=](int64_t off) {
        const uint32_t a = u32s(off + 4), b = u32s(off + 20);
        return a > 0 && a < 64 && u32s(off + 8) < 2 && b > 0 && b < 64 && u32s(off + 24) < 2;
    };
    if (!settle(S_genericContainers, containers_n * 16, containers_valid, containers_pre, 16)) return false;
    int64_t gparams_n = 0;
    for (int64_t r = 0; r < containers_n; ++r) {
        const int64_t rec = off_[S_genericContainers] + r * 16;
        gparams_n = std::max(gparams_n, (int64_t)i32(rec + 12) + i32(rec + 4));
    }
    
    const Valid gparams_valid = [=](int64_t off) {
        for (int64_t r = 0; r < containers_n; ++r) {
            const int64_t rec = off_[S_genericContainers] + r * 16;
            const int32_t argc = i32(rec + 4), gps = i32(rec + 12);
            for (int32_t k = 0; k < argc; ++k) {
                const int64_t p = off + ((int64_t)gps + k) * 16;
                if (gps + k >= gparams_n || i32(p) != r || u16(p + 12) != k) return false;
            }
        }
        return true;
    };
    const Pre gparams_pre = [=](int64_t off) {
        return u32s(off) < (uint32_t)containers_n && u32s(off + 16) < (uint32_t)containers_n;
    };
    if (!settle(S_genericParameters, gparams_n * 16, gparams_valid, gparams_pre, 16)) return false;
    int64_t constraints_n = 0;
    for (int64_t r = 0; r < gparams_n; ++r) {
        const int64_t rec = off_[S_genericParameters] + r * 16;
        constraints_n = std::max(constraints_n, (int64_t)u16(rec + 8) + u16(rec + 10));
    }
    settle(S_genericParameterConstraints, constraints_n * 4, type_array(constraints_n), type_pre(), 4);

    // images: 40 byte records whose typeStart runs cover every typedef in order
    int64_t images_n = 0;
    for (const Range& r : regions()) {
        for (int64_t o = (r.a + 3) & ~3ll; o + 40 <= r.b && !images_n; o += 4) {
            if (u32(o + 8) != 0 || u32(o + 12) == 0 || u32(o + 12) >= (uint32_t)td_count || u32s(o + 48) != u32(o + 12)) continue;
            int64_t n = 0, cur = 0, p = o;
            while (p + 40 <= n_ && cur < td_count) {
                const int32_t name = i32(p), asm_ = i32(p + 4), ts = i32(p + 8), tc = i32(p + 12);
                if (ts != cur || tc < 0 || asm_ < 0 || name < 0) { n = 0; break; }
                cur += tc;
                ++n;
                p += 40;
            }
            if (cur == td_count && n > 10) { images_n = n; place(S_images, o, n * 40); }
        }
    }
    if (!images_n) { say("  images unresolved"); return false; }
    int64_t attr_ranges_n = 0, asm_n = 0;
    for (int64_t r = 0; r < images_n; ++r) {
        const int64_t rec = off_[S_images] + r * 40;
        attr_ranges_n = std::max(attr_ranges_n, (int64_t)i32(rec + 32) + i32(rec + 36));
        asm_n = std::max(asm_n, (int64_t)i32(rec + 4) + 1);
    }

    // Every record carries an assembly token, which the windows sliding over zeroed fields never do
    const Valid assemblies_valid = [=](int64_t off) {
        for (int64_t r = 0; r < asm_n; ++r) {
            const int64_t rec = off + r * 64;
            const int32_t img = i32(rec), refc = i32(rec + 12);
            if (img < 0 || img >= images_n || refc < 0 || refc >= 512 || (u32(rec + 4) >> 24) != 0x20) return false;
        }
        return true;
    };
    const Pre assemblies_pre = [=](int64_t off) { return u32s(off) < (uint32_t)images_n && u32s(off + 64) < (uint32_t)images_n; };
    if (!settle(S_assemblies, asm_n * 64, assemblies_valid, assemblies_pre, 64)) return false;
    int64_t refasm_n = 0;
    for (int64_t r = 0; r < asm_n; ++r) {
        const int64_t rec = off_[S_assemblies] + r * 64;
        refasm_n = std::max(refasm_n, (int64_t)i32(rec + 8) + i32(rec + 12));
    }

    // attributeDataRange keeps one end sentinel whose startOffset is the attributeData size
    const Valid ranges_valid = [=](int64_t off) {
        int32_t last = -1;
        for (int64_t r = 0; r <= attr_ranges_n; ++r) {
            const int32_t so = i32(off + r * 8 + 4);
            if (so < 0 || so < last) return false;
            last = so;
        }
        return true;
    };
    const Pre ranges_pre = [=](int64_t off) {
        return u32s(off + 4) <= u32s(off + 12) && u32s(off + 12) <= u32s(off + 20) && u32s(off + 20) < (1u << 26);
    };
    if (!settle(S_attributeDataRange, (attr_ranges_n + 1) * 8, ranges_valid, ranges_pre, 8)) return false;
    const int64_t attr_data_size = i32(off_[S_attributeDataRange] + attr_ranges_n * 8 + 4);

    // interfaceOffsets, then interfaces: per type its interfaces are a subset of its offsets range
    const Valid ioffs_valid = [=](int64_t off) {
        for (int64_t r = 0; r < ioff_n; ++r) {
            const int32_t t = i32(off + r * 8), o = i32(off + r * 8 + 4);
            if (t < 0 || t >= types_count || o < 0 || o >= 4096) return false;
        }
        return true;
    };
    const Pre ioffs_pre = [=](int64_t off) {
        return type_index(off) && u32s(off + 4) < 4096 && type_index(off + 8) && u32s(off + 12) < 4096;
    };
    if (!settle(S_interfaceOffsets, ioff_n * 8, ioffs_valid, ioffs_pre, 8)) return false;
    const int64_t io_base = off_[S_interfaceOffsets];
    std::vector<int64_t> sample;
    for (int64_t r = 0; r < td_count; ++r)
        if (tdu16(r, 22) > 0 && tdu16(r, 23) > 0) sample.push_back(r);
    std::sort(sample.begin(), sample.end(), [&](int64_t x, int64_t y) { return tdu16(x, 22) > tdu16(y, 22); });
    if (sample.size() > 64) sample.resize(64);
    const Valid interfaces_valid = [=](int64_t off) {
        int64_t ok = 0;
        for (int64_t k = 0; k < ifaces_n; ++k) if (type_index(off + k * 4)) ++ok;
        if (ok / (double)ifaces_n < 0.999) return false;
        for (int64_t t : sample) {
            const int32_t is = tdi(t, 13), ios = tdi(t, 15);
            const int ic = tdu16(t, 22), ioc = tdu16(t, 23);
            for (int j = 0; j < ic; ++j) {
                const int64_t idx = (int64_t)is + j;
                if (idx < 0 || idx >= ifaces_n) return false;
                const int32_t v = i32(off + idx * 4);
                bool found = false;
                for (int q = 0; q < ioc && !found; ++q) {
                    const int64_t io = (int64_t)ios + q;
                    if (io >= 0 && io < ioff_n && i32(io_base + io * 8) == v) found = true;
                }
                if (!found) return false;
            }
        }
        return true;
    };
    if (!settle(S_interfaces, ifaces_n * 4, interfaces_valid, type_pre(), 4)) return false;

    // nestedTypes holds every nested typedef exactly once
    std::vector<uint8_t> member((size_t)td_count, 0);
    int64_t members = 0;
    for (int64_t r = 0; r < td_count; ++r) {
        const int vis = tdi(r, 7) & 7;
        if (vis >= 2 && vis <= 7) { member[(size_t)r] = 1; ++members; }
    }
    if (members != nested_n) { say("  nested visibility count %lld != %lld", (long long)members, (long long)nested_n); return false; }
    const Valid nested_valid = [=](int64_t off) {
        std::vector<uint8_t> seen((size_t)td_count, 0);
        for (int64_t k = 0; k < nested_n; ++k) {
            const int32_t v = i32(off + k * 4);
            if (v < 0 || v >= td_count || !member[(size_t)v] || seen[(size_t)v]) return false;
            seen[(size_t)v] = 1;
        }
        return true;
    };
    const Pre nested_pre = [=](int64_t off) {
        const uint32_t a = u32s(off), b = u32s(off + 4);
        return a < (uint32_t)td_count && b < (uint32_t)td_count && member[a] && member[b];
    };
    if (!settle(S_nestedTypes, nested_n * 4, nested_valid, nested_pre, 4)) return false;

    // vtableMethods: MethodDef or MethodRef encoded indices, or a bare small index
    const auto vt_entry = [=](uint32_t v) { const uint32_t k = v >> 29; return k == 3 || k == 6 || (v > 0 && v < (uint32_t)td_count); };
    const Valid vtable_valid = [=](int64_t off) {
        for (int64_t k = 0; k < vtable_n; ++k) if (!vt_entry(u32(off + k * 4))) return false;
        return true;
    };
    const Pre vtable_pre = [=](int64_t off) {
        for (int k = 0; k < 8; ++k) if (!vt_entry(u32s(off + k * 4))) return false;
        return true;
    };
    if (!settle(S_vtableMethods, vtable_n * 4, vtable_valid, vtable_pre, 4)) return false;

    // string literals: (length, dataIndex) records where each dataIndex is the running total
    Chain c = longest_chain(
        [=](int64_t o, int64_t limit, int64_t& n, int64_t& total) {
            while (o + 8 <= limit) {
                const int32_t ln = i32(o), di = i32(o + 4);
                if (ln < 0 || di != total) break;
                total += ln;
                ++n;
                o += 8;
            }
        },
        1000, [=](int64_t o) { return u32s(o + 4) == 0 && u32s(o) < (1u << 24) && u32s(o + 12) == u32s(o); });
    if (c.off < 0) { say("  stringLiteral unresolved"); return false; }
    place(S_stringLiteral, c.off, c.n * 8);
    const int64_t literal_data_size = c.extra;

    // unresolved indirect call ranges: (start, count) records chaining from zero
    c = longest_chain(
        [=](int64_t o, int64_t limit, int64_t& n, int64_t& cur) {
            while (o + 8 <= limit) {
                const int32_t s = i32(o), cnt = i32(o + 4);
                if (s != cur || cnt < 0 || cnt > 64) break;
                cur += cnt;
                ++n;
                o += 8;
            }
        },
        500, [=](int64_t o) { return u32s(o) == 0 && u32s(o + 4) < 64 && u32s(o + 8) == u32s(o + 4); });
    int64_t unresolved_types_n = 0;
    if (c.off >= 0) {
        place(S_unresolvedIndirectCallParameterRanges, c.off, c.n * 8);
        unresolved_types_n = c.extra;
        settle(S_unresolvedIndirectCallParameterTypes, unresolved_types_n * 4, type_array(unresolved_types_n), type_pre(), 4);
    }

    // Settled after the type index tables and the indirect call ranges, whose small trailing values it would otherwise swallow
    settle(S_referencedAssemblies, refasm_n * 4, small_array(refasm_n, (uint32_t)asm_n), small_pre((uint32_t)asm_n), 4);

    // default value tables: (index, typeIndex, dataIndex) with both indices increasing
    const auto triples = [=](int64_t idx_limit, bool monotonic_data, int64_t size_min, int64_t size_max) {
        return Step([=](int64_t o, int64_t limit, int64_t& n, int64_t& maxdata) {
            int32_t last = -1;
            maxdata = -1;
            while (o + 12 <= limit) {
                const int32_t i = i32(o), t = i32(o + 4), d = i32(o + 8);
                if (i <= last || i >= idx_limit || t < 0 || t >= types_count || d < size_min || d > size_max) break;
                if (monotonic_data && d != -1 && d <= maxdata) break;
                last = i;
                maxdata = std::max(maxdata, (int64_t)d);
                ++n;
                o += 12;
            }
        });
    };
    const auto triples_pre = [=](int64_t idx_limit) {
        return Pre([=](int64_t o) {
            return u32s(o) < (uint32_t)idx_limit && type_index(o + 4) && i32s(o + 12) > i32s(o) && u32s(o + 12) < (uint32_t)idx_limit && type_index(o + 16);
        });
    };
    c = longest_chain(triples(fields_n, true, -1, INT32_MAX), 100, triples_pre(fields_n));
    if (c.off < 0) { say("  fieldDefaultValues unresolved"); return false; }
    place(S_fieldDefaultValues, c.off, c.n * 12);
    int64_t default_data_max = c.extra;
    c = longest_chain(triples(params_n, true, -1, INT32_MAX), 50, triples_pre(params_n));
    if (c.off < 0) { say("  parameterDefaultValues unresolved"); return false; }
    place(S_parameterDefaultValues, c.off, c.n * 12);
    default_data_max = std::max(default_data_max, c.extra);
    c = longest_chain(triples(fields_n, false, 0, 1 << 20), 50, triples_pre(fields_n));
    if (c.off >= 0) place(S_fieldMarshaledSizes, c.off, c.n * 12);

    // string: every typedef name index lands on a NUL terminated identifier
    std::vector<int64_t> probe;
    int64_t str_max = 0;
    for (int64_t r = 0; r < td_count; ++r) {
        str_max = std::max(str_max, (int64_t)std::max(tdi(r, 0), tdi(r, 1)));
        if (r < 2000) { probe.push_back(tdi(r, 0)); probe.push_back(tdi(r, 1)); }
    }
    for (int64_t r = 0; r < methods_n; ++r) str_max = std::max(str_max, (int64_t)i32(off_[S_methods] + r * 0x24));
    std::sort(probe.begin(), probe.end());
    probe.erase(std::unique(probe.begin(), probe.end()), probe.end());
    probe.erase(std::remove_if(probe.begin(), probe.end(), [](int64_t p) { return p <= 0; }), probe.end());
    const auto name_at = [=](int64_t o) {
        const uint8_t before = body_[(size_t)o - 1], first = body_[(size_t)o];
        return before == 0 && (first == 0 || (first > 32 && first < 127));
    };
    const Valid string_valid = [=](int64_t off) {
        if (off + str_max + 1 > n_) return false;
        for (int64_t p : probe) if (!name_at(off + p)) return false;
        return true;
    };
    const Pre string_pre = [=](int64_t off) {
        for (size_t k = 0; k < 6 && k < probe.size(); ++k) if (!name_at(off + probe[k])) return false;
        return true;
    };
    {
        const std::vector<int64_t> cands = candidates(str_max + 1, string_valid, string_pre);
        if (cands.size() != 1) { say("  string unresolved, %zu candidates", cands.size()); return false; }
        int64_t end = cands[0] + str_max;
        while (end < n_ && body_[(size_t)end] != 0) ++end;
        int64_t size = end + 1 - cands[0];
        for (const Span& sp : spans_)
            if ((int64_t)sp.offset == cands[0] && fits(sp.size, size)) size = sp.size;
        place(S_string, cands[0], size);
    }

    // leftovers whose size only the tiling gives
    for (const Range& r : regions()) {
        const int64_t size = r.b - r.a;
        if (!placed_[S_attributeData] && fits(size, attr_data_size)) {
            place(S_attributeData, r.a, attr_data_size);
        } else if (!placed_[S_stringLiteralData] && fits(size, literal_data_size)) {
            place(S_stringLiteralData, r.a, literal_data_size);
        } else if (!placed_[S_fieldAndParameterDefaultValueData] && size > default_data_max && size < default_data_max + 4096) {
            place(S_fieldAndParameterDefaultValueData, r.a, size);
        } else if (!placed_[S_fieldRefs] && size % 8 == 0 && size < 65536) {
            bool ok = true;
            for (int64_t k = 0; k < size / 8 && ok; ++k) {
                const int32_t t = i32(r.a + k * 8), f = i32(r.a + k * 8 + 4);
                ok = t >= 0 && t < types_count && f >= 0 && f < 256;
            }
            if (ok) place(S_fieldRefs, r.a, size);
        }
    }

    // The largest region of distinct typedef indices, since a single zero pad between two sections is one too
    {
        Range best{-1, -1};
        for (const Range& r : regions()) {
            const int64_t size = r.b - r.a;
            if (size % 4 == 0 && size < (1 << 20) && size > best.b - best.a && typedef_set(size / 4)(r.a)) best = r;
        }
        if (!placed_[S_exportedTypeDefinitions] && best.a >= 0) place(S_exportedTypeDefinitions, best.a, best.b - best.a);
    }

    // fixed size sections still unplaced share the leftover regions, alone or in pairs
    struct Pending { int sec; int64_t size; Valid valid; };
    std::vector<Pending> pending;
    if (!placed_[S_attributeData]) pending.push_back({S_attributeData, attr_data_size, nullptr});
    if (!placed_[S_genericParameterConstraints]) pending.push_back({S_genericParameterConstraints, constraints_n * 4, type_array(constraints_n)});
    if (!placed_[S_unresolvedIndirectCallParameterTypes] && unresolved_types_n) pending.push_back({S_unresolvedIndirectCallParameterTypes, unresolved_types_n * 4, type_array(unresolved_types_n)});
    const auto pad4 = [](int64_t v) { return (v + 3) & ~3ll; };
    // The file can end in zero padding after the last section
    const auto fills = [&](const Range& r, int64_t used) {
        if (fits(r.b - r.a, used)) return true;
        if (used > r.b - r.a) return false;
        for (int64_t o = r.a + used; o < r.b; ++o) if (body_[(size_t)o] != 0) return false;
        return true;
    };
    for (const Range& r : regions()) {
        const int64_t size = r.b - r.a;
        bool done = false;
        for (size_t i = 0; i < pending.size() && !done; ++i) {
            if (fills(r, pending[i].size) && (!pending[i].valid || pending[i].valid(r.a))) {
                place(pending[i].sec, r.a, pending[i].size);
                pending.erase(pending.begin() + i);
                done = true;
            }
        }
        for (size_t x = 0; x < pending.size() && !done; ++x)
            for (size_t y = 0; y < pending.size() && !done; ++y) {
                if (x == y) continue;
                const Pending& px = pending[x];
                const Pending& py = pending[y];
                if (!fills(r, px.size + pad4(py.size)) && !fills(r, pad4(px.size) + py.size)) continue;
                const int64_t ox = r.a, oy = r.a + pad4(px.size);
                if ((px.valid && !px.valid(ox)) || (py.valid && !py.valid(oy))) continue;
                place(px.sec, ox, px.size);
                place(py.sec, oy, py.size);
                const int hi = (int)std::max(x, y), lo = (int)std::min(x, y);
                pending.erase(pending.begin() + hi);
                pending.erase(pending.begin() + lo);
                done = true;
            }
        // The exported table has no size of its own, so it takes what a region leaves beside one pending section
        for (size_t i = 0; i < pending.size() && !done && !placed_[S_exportedTypeDefinitions]; ++i) {
            const Pending& p = pending[i];
            const int64_t rest = size - p.size;
            if (rest <= 0 || rest % 4 || p.size % 4) continue;
            const Valid exported = typedef_set(rest / 4);
            int64_t po = -1, eo = -1;
            if (exported(r.a) && (!p.valid || p.valid(r.a + rest))) { eo = r.a; po = r.a + rest; }
            else if ((!p.valid || p.valid(r.a)) && exported(r.a + p.size)) { po = r.a; eo = r.a + p.size; }
            if (po < 0) continue;
            place(S_exportedTypeDefinitions, eo, rest);
            place(p.sec, po, p.size);
            pending.erase(pending.begin() + i);
            done = true;
        }
    }
    for (const Pending& p : pending) say("  %-40s unresolved", v31::kSectionNames[p.sec]);
    return pending.empty();
}

bool Solver::run(v31::Layout& out, std::vector<Span>& slack) {
    const bool ok = solve_all();
    for (int s = 0; s < 31; ++s) {
        out.section[s].offset = placed_[s] ? (uint32_t)off_[s] : 0;
        out.section[s].size   = placed_[s] ? (uint32_t)size_[s] : 0;
    }
    slack.clear();
    for (const Range& r : regions()) slack.push_back({(uint32_t)r.a, (uint32_t)(r.b - r.a)});
    std::vector<const char*> missing;
    for (int s = 0; s < 31; ++s)
        if (!placed_[s] && s != S_windowsRuntimeTypeNames && s != S_windowsRuntimeStrings) missing.push_back(v31::kSectionNames[s]);
    for (const char* m : missing) say("  missing: %s", m);
    out.ok = ok && missing.empty();
    return out.ok;
}

}  // namespace

std::vector<Span> header_pairs(const std::vector<uint8_t>& body, uint32_t g_C) {
    std::vector<Span> out;
    const uint32_t n = (uint32_t)body.size();
    for (int slot = 0; slot < 31; ++slot) {
        const size_t o = 8 + (size_t)slot * 8;
        uint32_t size, raw;
        memcpy(&size, body.data() + o, 4);
        memcpy(&raw, body.data() + o + 4, 4);
        if (raw < g_C) break;
        const uint32_t offset = raw - g_C;
        if (size == 0 || offset >= n || (uint64_t)offset + size > n) break;
        out.push_back({offset, size});
    }
    return out;
}

bool solve(const Input& in, v31::Layout& out, std::vector<Span>& slack, void (*log)(const char*)) {
    Solver s(in, log);
    return s.run(out, slack);
}

}  // namespace solver
