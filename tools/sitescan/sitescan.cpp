#define _CRT_SECURE_NO_WARNINGS
// sitescan recovers the addresses the proxy carries as constants, so the shipped loader never looks
// for anything. Point it at a game dir and it prints the block for dll/build_profile.h.
//
//   build\sitescan.exe <game dir>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "../../src/pe.h"

namespace {

bool read_file(const std::string& path, std::vector<uint8_t>& out) {
	FILE* f = fopen(path.c_str(), "rb");
	if (!f)
		return false;
	fseek(f, 0, SEEK_END);
	const long n = ftell(f);
	fseek(f, 0, SEEK_SET);
	out.resize((size_t)n);
	const bool ok = fread(out.data(), 1, (size_t)n, f) == (size_t)n;
	fclose(f);
	return ok;
}

// The file's own bytes, addressed by RVA. Only sections with raw data answer.
struct Image {
	std::vector<uint8_t> file;
	pe::Image pe;
	uint64_t base = 0;
	uint32_t stamp = 0, size_of_image = 0;

	const uint8_t* at(uint32_t rva, uint32_t need = 1) const {
		for (const pe::Section& s : pe.sections) {
			if (rva < s.va || rva >= s.va + s.vsize)
				continue;
			const uint32_t into = rva - s.va;
			if (into + need > s.rawsize)
				return nullptr;
			return file.data() + s.rawptr + into;
		}
		return nullptr;
	}
	const pe::Section* section(const char* name) const {
		return pe::section(pe, name);
	}
};

bool load(const std::string& path, Image& img) {
	if (!read_file(path, img.file))
		return false;
	if (!pe::parse(img.pe, img.file.data(), img.file.size(), false))
		return false;

	const uint32_t e = pe::rd32(img.file.data(), 0x3c);
	img.stamp = pe::rd32(img.file.data(), e + 8);
	img.base = pe::rd64(img.file.data(), e + 24 + 24);
	img.size_of_image = pe::rd32(img.file.data(), e + 24 + 56);
	return true;
}

int32_t rel32(const Image& img, uint32_t rva) {
	const uint8_t* p = img.at(rva + 1, 4);
	return p ? (int32_t)pe::rd32(p, 0) : 0;
}

// Every pointer sized slot outside .text holding the address of `target`.
void slots_to(const Image& img, uint32_t target, std::vector<uint32_t>& out) {
	for (const pe::Section& s : img.pe.sections) {
		if (strstr(s.name, "text"))
			continue;
		for (uint32_t at = s.va; at + 8 <= s.va + s.vsize; at += 8) {
			const uint8_t* p = img.at(at, 8);
			if (p && pe::rd64(p, 0) == img.base + target)
				out.push_back(at);
		}
	}
}

// Every RIP relative lea or mov in .text that reaches `target`, as instruction RVAs.
void refs_to(const Image& img, uint32_t target, std::vector<uint32_t>& out) {
	const pe::Section* text = img.section("text");
	if (!text)
		return;

	for (uint32_t at = text->va; at + 7 <= text->va + text->vsize; ++at) {
		const uint8_t* p = img.at(at, 7);
		if (!p)
			continue;
		if (p[0] < 0x40 || p[0] > 0x4F)
			continue;
		if (p[1] != 0x8B && p[1] != 0x8D)
			continue;
		if ((p[2] & 0xC7) != 0x05)
			continue;
		if (at + 7 + (uint32_t)(int32_t)pe::rd32(p, 3) == target)
			out.push_back(at);
	}
}

bool function_bounds(const Image& img, uint32_t rva, uint32_t& begin, uint32_t& end) {
	const pe::Section* pdata = img.section("pdata");
	if (!pdata)
		return false;

	for (uint32_t i = 0; i < pdata->vsize / 12; ++i) {
		const uint8_t* entry = img.at(pdata->va + i * 12, 12);
		if (!entry)
			break;
		const uint32_t b = pe::rd32(entry, 0), e = pe::rd32(entry, 4);
		if (rva >= b && rva < e) {
			begin = b;
			end = e;
			return true;
		}
	}
	return false;
}

// The decipher routine is the only function taking both section name strings. It is reached through
// an argument shim that .pdata has no entry for, so the shim's start comes from the one call that
// lands just above its jmp.
bool unity_sites(const Image& img, uint32_t& call_site, uint32_t& verify_site) {
	const pe::Section* text = img.section("text");
	if (!text)
		return false;

	const char* names[2] = {".text", "il2cpp"};
	std::vector<uint32_t> owners[2];
	for (int i = 0; i < 2; ++i) {
		const size_t len = strlen(names[i]) + 1;
		for (const pe::Section& s : img.pe.sections) {
			if (strstr(s.name, "text"))
				continue;
			for (uint32_t at = s.va; at + len <= s.va + s.vsize; ++at) {
				const uint8_t* p = img.at(at, (uint32_t)len);
				if (!p || memcmp(p, names[i], len) != 0)
					continue;

				std::vector<uint32_t> slots;
				slots_to(img, at, slots);
				for (uint32_t slot : slots) {
					std::vector<uint32_t> refs;
					refs_to(img, slot, refs);
					for (uint32_t ref : refs) {
						uint32_t begin = 0, end = 0;
						if (function_bounds(img, ref, begin, end))
							owners[i].push_back(begin);
					}
				}
			}
		}
	}

	uint32_t patcher = 0;
	for (uint32_t a : owners[0])
		for (uint32_t b : owners[1])
			if (a == b && (patcher == 0 || patcher == a))
				patcher = a;
	if (!patcher) {
		printf("  no single function takes both section names\n");
		return false;
	}
	printf("  decipher routine   0x%X\n", patcher);

	uint32_t jmp = 0;
	for (uint32_t at = text->va; at + 5 < text->va + text->vsize && !jmp; ++at) {
		const uint8_t* p = img.at(at, 5);
		if (p && p[0] == 0xE9 && at + 5 + (uint32_t)rel32(img, at) == patcher)
			jmp = at;
	}
	if (!jmp) {
		printf("  nothing jumps to it\n");
		return false;
	}

	uint32_t shim = 0;
	for (uint32_t at = text->va; at + 5 < text->va + text->vsize && !call_site; ++at) {
		const uint8_t* p = img.at(at, 5);
		if (!p || p[0] != 0xE8)
			continue;
		const uint32_t target = at + 5 + (uint32_t)rel32(img, at);
		if (target > jmp || target + 32 < jmp)
			continue;
		shim = target;
		call_site = at;
	}
	if (!call_site) {
		printf("  nothing calls the shim above 0x%X\n", jmp);
		return false;
	}
	printf("  argument shim      0x%X, jmp at 0x%X\n", shim, jmp);

	uint32_t begin = 0, end = 0;
	if (!function_bounds(img, call_site, begin, end)) {
		printf("  the caller at 0x%X has no .pdata entry\n", call_site);
		return false;
	}
	for (uint32_t at = call_site + 5; at + 7 < end && !verify_site; ++at) {
		const uint8_t* p = img.at(at, 7);
		if (p && p[0] == 0xE8 && p[5] == 0x85 && p[6] == 0xC0)
			verify_site = at;
	}
	if (!verify_site) {
		printf("  no verify call follows 0x%X\n", call_site);
		return false;
	}
	return true;
}

// The one place .text holds these bytes, or 0.
uint32_t only_match(const Image& img, const std::vector<uint8_t>& bytes) {
	const pe::Section* text = img.section("text");
	uint32_t found = 0;
	for (uint32_t rva = text->va; rva + bytes.size() <= text->va + text->vsize; ++rva) {
		const uint8_t* p = img.at(rva, (uint32_t)bytes.size());
		if (!p || memcmp(p, bytes.data(), bytes.size()) != 0)
			continue;
		if (found)
			return 0;
		found = rva;
	}
	return found;
}

// The sites in MetadataCache::Initialize the proxy edits when a stock image is shipped. They all
// hang off the check on the key blob's location, four compares against fixed bounds that read as
// nothing else in the image.
struct MetadataSites {
	uint32_t stage1 = 0, gate = 0, gate_end = 0, fetch = 0, stage2 = 0, insert = 0;
	uint32_t buffer = 0, shuffle = 0;
};

// cmp [rax],8 then cmp [rax],180h then cmp [rax+4],1 then cmp [rax+4],100h. The branches between
// them are skipped over rather than matched, because their displacements move between builds.
int64_t find_gate(const Image& img, const pe::Section& text) {
	const uint8_t first[] = {0x83, 0x38, 0x08};
	const uint8_t rest[3][7] = {{0x81, 0x38, 0x80, 0x01, 0x00, 0x00},
	                            {0x83, 0x78, 0x04, 0x01},
	                            {0x81, 0x78, 0x04, 0x00, 0x01, 0x00, 0x00}};
	const uint32_t sizes[3] = {6, 4, 7};

	int64_t found = -1;
	for (uint32_t rva = text.va; rva + 64 < text.va + text.vsize; ++rva) {
		const uint8_t* p = img.at(rva, 64);
		if (!p || memcmp(p, first, sizeof first) != 0)
			continue;

		uint32_t at = 3;
		bool all = true;
		for (int k = 0; k < 3 && all; ++k) {
			all = false;
			for (uint32_t i = at; i + sizes[k] <= 64; ++i) {
				if (memcmp(p + i, rest[k], sizes[k]) != 0)
					continue;
				at = i + sizes[k];
				all = true;
				break;
			}
		}
		if (!all)
			continue;
		if (found >= 0) {
			printf("  the key blob check matches more than once\n");
			return -1;
		}
		found = rva;
	}
	return found;
}

bool metadata_sites(const Image& img, MetadataSites& out) {
	const pe::Section* text = img.section("text");
	if (!text)
		return false;

	const int64_t first_cmp = find_gate(img, *text);
	if (first_cmp < 0) {
		printf("  the key blob check was not found\n");
		return false;
	}

	// mov rax, cs:<buffer global> sits immediately before the first compare and names the global.
	const uint32_t load = (uint32_t)first_cmp - 7;
	const uint8_t* p = img.at(load, 7);
	if (!p || p[0] != 0x48 || p[1] != 0x8B || p[2] != 0x05) {
		printf("  no buffer load before the check at 0x%llX\n", (unsigned long long)first_cmp);
		return false;
	}
	out.gate = load;
	out.buffer = load + 7 + (uint32_t)(int32_t)pe::rd32(p, 3);

	// Stage 1 is the call directly before that load.
	const uint8_t* q = img.at(load - 5, 5);
	if (!q || q[0] != 0xE8) {
		printf("  no stage 1 call before 0x%X\n", load);
		return false;
	}
	out.stage1 = load - 5;

	// The check ends past the last of its four branches, so walking off the end of the compares
	// and branches lands on it.
	uint32_t at = (uint32_t)first_cmp;
	for (int guard = 0; guard < 16; ++guard) {
		const uint8_t* i = img.at(at, 8);
		if (!i)
			return false;
		if (i[0] == 0x83)
			at += i[1] == 0x78 ? 4 : 3;
		else if (i[0] == 0x81)
			at += i[1] == 0x78 ? 7 : 6;
		else if (i[0] == 0x0F && (i[1] & 0xF0) == 0x80)
			at += 6;
		else if ((i[0] & 0xF0) == 0x70)
			at += 2;
		else
			break;
	}
	out.gate_end = at;

	// Past the check come the three calls that finish the decode. The first is the backend request,
	// which is the one whose answer is tested, and the other two follow it in order.
	uint32_t seen = 0;
	for (uint32_t rva = out.gate_end; rva < out.gate_end + 0x200 && seen < 3; ++rva) {
		const uint8_t* i = img.at(rva, 7);
		if (!i || i[0] != 0xE8)
			continue;
		if (seen == 0 && (i[5] != 0x84 || i[6] != 0xC0))
			continue;
		(seen == 0 ? out.fetch : seen == 1 ? out.stage2 : out.insert) = rva;
		++seen;
		rva += 4;
	}
	if (seen < 3) {
		printf("  only %u of the three decode calls follow 0x%X\n", seen, out.gate_end);
		return false;
	}

	// The field shuffle is the function whose address is taken right after the insertion call.
	const uint8_t* lea = img.at(out.insert + 5, 7);
	if (!lea || (lea[0] != 0x48 && lea[0] != 0x4C) || lea[1] != 0x8D) {
		printf("  no function address is taken after the insertion call\n");
		return false;
	}
	out.shuffle = out.insert + 12 + (uint32_t)(int32_t)pe::rd32(lea, 3);
	return true;
}

} // namespace

int main(int argc, char** argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: sitescan <game dir>\n");
		return 2;
	}
	std::string dir = argv[1];
	while (!dir.empty() && (dir.back() == '\\' || dir.back() == '/'))
		dir.pop_back();

	Image up;
	if (!load(dir + "\\UnityPlayer.dll", up)) {
		fprintf(stderr, "cannot read UnityPlayer.dll in %s\n", dir.c_str());
		return 1;
	}
	printf("UnityPlayer.dll  timestamp 0x%08X  SizeOfImage 0x%08X\n", up.stamp, up.size_of_image);

	uint32_t call_site = 0, verify_site = 0;
	if (!unity_sites(up, call_site, verify_site))
		return 1;

	Image ga;
	const bool have_ga = load(dir + "\\GameAssembly.dll", ga);
	if (have_ga)
		printf("GameAssembly.dll timestamp 0x%08X  SizeOfImage 0x%08X\n", ga.stamp, ga.size_of_image);

	printf("\nconstexpr uint32_t kUnityTimeDateStamp = 0x%08X;\n", up.stamp);
	printf("constexpr uint32_t kUnitySizeOfImage   = 0x%08X;\n", up.size_of_image);
	printf("constexpr uint32_t kDecipherCallRva    = 0x%X;\n", call_site);
	printf("constexpr uint32_t kDecipherVerifyRva  = 0x%X;\n", verify_site);
	// The stock bytes of kTableCopies in dll/runtime.cpp. A site that prints 0 has changed.
	printf("constexpr uint32_t kPaddingCopyRva = 0x%X;\n",
	       only_match(up, {0x48, 0x8B, 0x70, 0x10, 0x0F, 0xB7, 0x48, 0x08, 0x4C, 0x8B, 0x20, 0x48, 0xC1, 0xE6, 0x03, 0x48, 0xC1, 0xFE, 0x03}));
	printf("constexpr uint32_t kPaddingReadRva = 0x%X;\n",
	       only_match(up, {0x41, 0x8B, 0x45, 0x78, 0x48, 0x8B, 0x0C, 0xC7}));
	printf("constexpr uint32_t kShuffleCopyRva = 0x%X;\n",
	       only_match(up, {0x48, 0x8B, 0x58, 0x10, 0x4C, 0x8B, 0x28, 0x48, 0xC1, 0xE3, 0x03, 0x48, 0xC1, 0xFB, 0x03}));
	printf("constexpr uint32_t kTableGrowRva = 0x%X;\n",
	       only_match(up, {0x48, 0x3B, 0xE8, 0x76, 0x11, 0x41, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x4B, 0x10, 0x8B, 0xD5}));
	if (have_ga) {
		printf("constexpr uint32_t kClientTimeDateStamp = 0x%08X;\n", ga.stamp);
		printf("constexpr uint32_t kClientSizeOfImage   = 0x%08X;\n", ga.size_of_image);

		MetadataSites m;
		if (metadata_sites(ga, m)) {
			printf("constexpr uint32_t kStage1CallRva = 0x%X;\n", m.stage1);
			printf("constexpr uint32_t kGateEndRva = 0x%X;\n", m.gate_end);
			printf("constexpr uint32_t kFetchCallRva = 0x%X;\n", m.fetch);
			printf("constexpr uint32_t kStage2CallRva = 0x%X;\n", m.stage2);
			printf("constexpr uint32_t kInsertCallRva = 0x%X;\n", m.insert);
			printf("constexpr uint32_t kMetadataBufferRva = 0x%X;\n", m.buffer);
			printf("constexpr uint32_t kFieldShuffleRva = 0x%X;\n", m.shuffle);
		} else {
			printf("\nthe metadata sites were not recovered, they have to be read out of IDA\n");
			return 1;
		}
	}
	return 0;
}
