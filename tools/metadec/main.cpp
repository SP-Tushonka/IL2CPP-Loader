#define _CRT_SECURE_NO_WARNINGS
// metadec unpacks EFT's global-metadata.dat into the stock il2cpp v107 image Cpp2IL reads.
//
//   metadec <global-metadata.dat> [-o unpacked.dat] [-d out.delta] [--hdiffz path]
//           [--report] [--body decoded.dat]
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <filesystem>
#ifdef _WIN32
#include <process.h>
#else
#include <cerrno>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "../../src/packed.h"
#include "../../src/v107.h"

namespace {

bool read_file(const char* path, std::vector<uint8_t>& out) {
	FILE* f = fopen(path, "rb");
	if (!f)
		return false;
	if (fseek(f, 0, SEEK_END) != 0) {
		fclose(f);
		return false;
	}
	const long n = ftell(f);
	if (n < 0 || fseek(f, 0, SEEK_SET) != 0) {
		fclose(f);
		return false;
	}
	out.resize((size_t)n);
	const bool ok = fread(out.data(), 1, (size_t)n, f) == (size_t)n;
	const bool closed = fclose(f) == 0;
	return ok && closed;
}

bool write_file(const char* path, const std::vector<uint8_t>& d) {
	FILE* f = fopen(path, "wb");
	if (!f)
		return false;
	const bool ok = fwrite(d.data(), 1, d.size(), f) == d.size();
	const bool closed = fclose(f) == 0;
	return ok && closed;
}

std::string beside_self(const char* self, const char* leaf) {
	std::string dir(self);
	const size_t cut = dir.find_last_of("\\/");
	return cut == std::string::npos ? std::string(leaf) : dir.substr(0, cut + 1) + leaf;
}

std::string quoted(const char* s) {
	return std::string("\"") + s + "\"";
}

#ifdef _WIN32
const char* kHdiffzName = "hdiffz.exe";
#else
const char* kHdiffzName = "hdiffz.elf";
#endif

// The delta the launcher applies to a stock file. Same hdiffz flags as the 4.x assembly tool.
int make_delta(const char* hdiffz, const char* packed_file, const char* image, const char* delta) {
#ifdef _WIN32
	return (int)_spawnl(_P_WAIT, hdiffz, quoted(hdiffz).c_str(), "-s-64", "-c-zstd-21-24", "-d",
	                    quoted(packed_file).c_str(), quoted(image).c_str(), quoted(delta).c_str(), nullptr);
#else
	const pid_t child = fork();
	if (child < 0)
		return -1;
	if (child == 0) {
		execlp(hdiffz, hdiffz, "-s-64", "-c-zstd-21-24", "-d", packed_file, image, delta, (char*)nullptr);
		_exit(127);
	}
	int status;
	while (waitpid(child, &status, 0) < 0) {
		if (errno != EINTR)
			return -1;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
#endif
}

bool same_path(const std::string& a, const std::string& b) {
	std::error_code error;
	if (std::filesystem::equivalent(a, b, error) && !error)
		return true;
	const auto left = std::filesystem::weakly_canonical(a, error);
	if (error)
		return false;
	const auto right = std::filesystem::weakly_canonical(b, error);
	return !error && left == right;
}

} // namespace

// Pointed at a packed file, metadec writes the unpacked image beside it. The input is never
// modified. --report only analyses.
int main(int argc, char** argv) {
	const char* in = nullptr;
	std::string out, delta, body;
	std::string hdiffz = beside_self(argv[0], kHdiffzName);
	bool want_report = false;
	bool delta_asked = false;

	for (int i = 1; i < argc; ++i) {
		if (!strcmp(argv[i], "-o") && i + 1 < argc)
			out = argv[++i];
		else if (!strcmp(argv[i], "-d") && i + 1 < argc) {
			delta = argv[++i];
			delta_asked = true;
		} else if (!strcmp(argv[i], "--hdiffz") && i + 1 < argc)
			hdiffz = argv[++i];
		else if (!strcmp(argv[i], "--report"))
			want_report = true;
		else if (!strcmp(argv[i], "--body") && i + 1 < argc)
			body = argv[++i];
		else if (argv[i][0] != '-' && !in)
			in = argv[i];
		else {
			fprintf(stderr, "unknown option, missing value, or extra input: %s\n", argv[i]);
			return 2;
		}
	}
	if (!in) {
		fprintf(stderr, "usage: metadec <global-metadata.dat> [-o unpacked.dat] [-d out.delta] "
		                "[--hdiffz path] [--report] [--body decoded.dat]\n");
		return 2;
	}
	if (!want_report && out.empty())
		out = beside_self(in, "global-metadata.unpacked.dat");
	std::vector<std::string> paths{in};
	for (const auto& output : {out, body, delta}) {
		if (output.empty())
			continue;
		for (const auto& previous : paths) {
			if (same_path(output, previous)) {
				fprintf(stderr, "input and output paths must be distinct: %s\n", output.c_str());
				return 2;
			}
		}
		paths.push_back(output);
	}

	std::vector<uint8_t> buf;
	if (!read_file(in, buf)) {
		fprintf(stderr, "cannot read %s\n", in);
		return 1;
	}
	printf("input   %s (%zu bytes)\n", in, buf.size());

	if (!packed::is_packed(buf.data(), buf.size())) {
		fprintf(stderr, "%s is not a packed metadata container\n", in);
		return 1;
	}

	packed::Decoded decoded;
	if (!packed::decode(buf, decoded)) {
		fprintf(stderr, "the container did not decode\n");
		return 1;
	}
	printf("  build %s, seed %u, stage 2 key %u, %u header bytes put back\n", decoded.version.c_str(),
	       decoded.seed, decoded.reduced, decoded.inserted);

	packed::Section s[packed::kSectionCount];
	packed::sections(buf, s);
	std::string layout_error;
	if (!v107::validate_layout(buf.size(), s, layout_error)) {
		fprintf(stderr, "invalid metadata layout: %s\n", layout_error.c_str());
		return 1;
	}
	size_t end = 0;
	for (int i = 0; i < packed::kSectionCount; ++i) {
		if (want_report)
			printf("    %2d  %-36s offset %9u  size %9u  count %8u\n", i, packed::kSectionNames[i],
			       s[i].offset, s[i].size, s[i].count);
		if (size_t(s[i].offset) + s[i].size > end)
			end = size_t(s[i].offset) + s[i].size;
	}
	printf("  %d sections, image ends at %zu of %zu bytes\n", packed::kSectionCount, end, buf.size());

	if (!body.empty()) {
		if (!write_file(body.c_str(), buf)) {
			fprintf(stderr, "cannot write %s\n", body.c_str());
			return 1;
		}
		printf("output  %s (decoded image, sections in packed order)\n", body.c_str());
	}

	// The emitted header says v107, so anything that moved the layout on has to stop here rather
	// than reach Cpp2IL as an image that reads but means something else. A build that added
	// sections leaves the bytes they hold unclaimed, which is the same evidence from the outside.
	const uint64_t unclaimed = buf.size() - end;
	if (unclaimed > 4096) {
		fprintf(stderr,
		        "\n  %llu bytes belong to no section. A build that adds sections reads this\n"
		        "  way, because the table is parsed as %d entries. v108 adds nine.\n",
		        (unsigned long long)unclaimed, packed::kSectionCount);
		return 1;
	}
	const std::vector<v107::Mismatch> wrong = v107::verify(s);
	if (!wrong.empty()) {
		fprintf(stderr, "\n  %zu section(s) are not the shape v107 states:\n", wrong.size());
		for (const v107::Mismatch& m : wrong)
			fprintf(stderr, "    %2d  %-36s record is %u bytes, v107 wants %u\n", m.section, m.name, m.actual,
			        m.expected);
		fprintf(stderr, "  This build is not v107. v108 moves the method specs and rgctx tables into\n"
		                "  the metadata and adds nine sections, so the table above is parsed wrong too.\n");
		return 1;
	}
	printf("  every section carries the record v107 states\n");
	if (want_report)
		return 0;
	if (out.empty())
		out = beside_self(in, "global-metadata.unpacked.dat");

	std::vector<uint8_t> image;
	std::string err;
	if (!v107::emit(buf, s, decoded.seed, image, err)) {
		fprintf(stderr, "\nemit failed: %s\n", err.c_str());
		return 1;
	}
	if (!write_file(out.c_str(), image)) {
		fprintf(stderr, "cannot write %s\n", out.c_str());
		return 1;
	}
	printf("\noutput  %s (%zu bytes, v107 image for Cpp2IL and Il2CppInterop)\n", out.c_str(), image.size());

	// The stock image replaces the shipped file, so the launcher patches it in place and the delta
	// ends there. It is only made on request.
	if (delta_asked) {
		const int rc = make_delta(hdiffz.c_str(), in, out.c_str(), delta.c_str());
		if (rc != 0) {
			fprintf(stderr, "\nhdiffz failed (%d) using %s\n", rc, hdiffz.c_str());
			return 1;
		}
		printf("output  %s (launcher delta, shipped file to the stock image)\n", delta.c_str());
	}
	return 0;
}
