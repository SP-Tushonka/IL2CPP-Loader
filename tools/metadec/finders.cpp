#include "finders.h"

#include <cstring>

#include "../../src/v31.h"

namespace finders {
namespace {

inline uint32_t ru(const uint8_t* p, int64_t o) { uint32_t v; memcpy(&v, p + o, 4); return v; }
inline int32_t  ri(const uint8_t* p, int64_t o) { int32_t v;  memcpy(&v, p + o, 4); return v; }
inline uint16_t ru16(const uint8_t* p, int64_t o) { uint16_t v; memcpy(&v, p + o, 2); return v; }

bool on_edge(const std::vector<int64_t>& edges, int64_t v) {
    for (size_t i = 0; i < edges.size(); ++i)
        if (edges[i] == v) return true;
    return false;
}

}  // namespace

std::vector<uint8_t> canonical_typedefs(const Body& body, int64_t td_offset, int64_t td_count,
                                        uint32_t rawkey) {
    std::vector<uint8_t> out((size_t)td_count * kTypeDefSize);
    int32_t perm[v31::kTypeDefFields], canon[v31::kTypeDefFields];
    v31::field_offsets(rawkey, perm);
    v31::field_offsets_canonical(canon);
    for (int64_t r = 0; r < td_count; ++r) {
        const uint8_t* src = body.data + td_offset + r * kTypeDefSize;
        uint8_t*       dst = out.data() + (size_t)r * kTypeDefSize;
        for (int f = 0; f < v31::kTypeDefFields; ++f) {
            const int w = (f >= 16 && f < 24) ? 2 : 4;
            memcpy(dst + canon[f], src + perm[f], (size_t)w);
        }
    }
    return out;
}

int64_t find_vtable(const Body& body, int64_t td_count, int64_t size,
                    const std::vector<int64_t>& edges) {
    const int64_t need = size / 4;
    if (need <= 0) return -1;

    int64_t found = -1, found_len = 0, runs = 0, run = 0, run_start = 0;
    for (int64_t o = 0; o + 4 <= body.size; o += 4) {
        const uint32_t v = ru(body.data, o);
        const uint32_t kind = v >> 29;
        if (kind == 3 || kind == 6 || (int64_t)v < td_count) {
            if (run == 0) run_start = o;
            ++run;
        } else {
            if (run >= need) {
                if (runs == 0) { found = run_start; found_len = run; }
                ++runs;
            }
            run = 0;
        }
    }
    if (run >= need) {
        if (runs == 0) { found = run_start; found_len = run; }
        ++runs;
    }
    if (runs != 1 || found < 0x100 || found + size > body.size) return -1;

    // A run longer than the array leaves slack. Prefer the one window that lands on a placed edge.
    const int64_t slack = found_len - need;
    if (slack > 0 && slack <= 64) {
        int64_t pick = -1, picks = 0;
        for (int64_t k = 0; k <= slack; ++k) {
            const int64_t b = found + k * 4;
            if (b < 0x100 || b + size > body.size) continue;
            if (on_edge(edges, b) || on_edge(edges, b + size)) {
                if (picks == 0) pick = b;
                ++picks;
            }
        }
        if (picks == 1) return pick;
    }
    return found;
}

int64_t find_nested(const Body& body, const std::vector<uint8_t>& canon_td, int64_t td_count,
                    int64_t size) {
    const int64_t n = size / 4;
    if (n <= 0 || td_count <= 0) return -1;

    std::vector<uint8_t> member((size_t)td_count, 0);
    int64_t members = 0;
    for (int64_t t = 0; t < td_count; ++t) {
        const int32_t vis = ri(canon_td.data(), t * kTypeDefSize + kOffFlags) & 7;
        if (vis >= 2 && vis <= 7) { member[(size_t)t] = 1; ++members; }
    }
    if (members != n) return -1;  // the set and the array must have equal cardinality

    std::vector<uint8_t> seen((size_t)td_count, 0);
    const int64_t pre = n < 24 ? n : 24;
    int64_t found = -1, hits = 0;

    for (int64_t b = 0x100; b + size <= body.size; b += 4) {
        int64_t k = 0;
        for (; k < pre; ++k) {
            const int32_t v = ri(body.data, b + k * 4);
            if (v < 0 || v >= td_count || !member[(size_t)v]) break;
        }
        if (k < pre) continue;

        memset(seen.data(), 0, seen.size());
        bool ok = true;
        for (k = 0; k < n; ++k) {
            const int32_t v = ri(body.data, b + k * 4);
            if (v < 0 || v >= td_count || !member[(size_t)v] || seen[(size_t)v]) { ok = false; break; }
            seen[(size_t)v] = 1;
        }
        if (!ok) continue;
        // n distinct members drawn from a set of size n is set equality.
        if (hits == 0) found = b;
        if (++hits > 1) return -1;
    }
    return found;
}

int64_t find_interfaces(const Body& body, const std::vector<uint8_t>& canon_td, int64_t td_count,
                        int64_t size, int64_t iface_off, int64_t iface_off_size) {
    const int64_t n = size / 4;
    if (n <= 0 || iface_off_size == 0) return -1;

    // The type with the most interfaces rejects almost every base, so the full pass runs rarely.
    int64_t a_start = -1, a_count = 0, a_io_start = 0, a_io_count = 0;
    for (int64_t t = 0; t < td_count; ++t) {
        const uint8_t* r = canon_td.data() + t * kTypeDefSize;
        const int64_t  ic = ru16(r, kOffInterfaceCnt);
        const int64_t  ioc = ru16(r, kOffIfaceOffCnt);
        if (ic <= a_count || ic == 0 || ioc == 0) continue;
        a_count = ic;
        a_start = ri(r, kOffInterfaceSt);
        a_io_start = ri(r, kOffIfaceOffSt);
        a_io_count = ioc;
    }
    if (a_start < 0) return -1;

    const int64_t ion = iface_off_size / 8;
    struct InSet {
        static bool f(const Body& b, int64_t io, int64_t ios, int64_t ioc, int64_t ion, int32_t v) {
            for (int64_t j = 0; j < ioc; ++j) {
                const int64_t idx = ios + j;
                if (idx < 0 || idx >= ion) return false;
                if (ri(b.data, io + idx * 8) == v) return true;
            }
            return false;
        }
    };

    int64_t found = -1, hits = 0;
    for (int64_t b = 0x100; b + size <= body.size; b += 4) {
        bool ok = true;
        for (int64_t j = 0; j < a_count && ok; ++j) {
            const int64_t idx = a_start + j;
            if (idx < 0 || idx >= n) { ok = false; break; }
            const int32_t v = ri(body.data, b + idx * 4);
            if (!InSet::f(body, iface_off, a_io_start, a_io_count, ion, v)) ok = false;
        }
        if (!ok) continue;

        for (int64_t t = 0; t < td_count && ok; ++t) {
            const uint8_t* r = canon_td.data() + t * kTypeDefSize;
            const int64_t  ic = ru16(r, kOffInterfaceCnt);
            const int64_t  ioc = ru16(r, kOffIfaceOffCnt);
            if (!ic || !ioc) continue;
            const int64_t is = ri(r, kOffInterfaceSt);
            const int64_t ios = ri(r, kOffIfaceOffSt);
            for (int64_t j = 0; j < ic; ++j) {
                const int64_t idx = is + j;
                if (idx < 0 || idx >= n) { ok = false; break; }
                const int32_t v = ri(body.data, b + idx * 4);
                if (!InSet::f(body, iface_off, ios, ioc, ion, v)) { ok = false; break; }
            }
        }
        if (!ok) continue;
        if (hits == 0) found = b;
        if (++hits > 1) return -1;
    }
    return found;
}

}  // namespace finders
