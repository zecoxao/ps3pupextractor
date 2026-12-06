// ps3pupextractor native CLI.
#include "exploder.hpp"
#include "pup.hpp"
#include "sce.hpp"
#include "util.hpp"
#include <cstdio>
#include <string>
#include <vector>
#include <algorithm>

using namespace ps3;

static bool has(const std::vector<std::string>& a, const std::string& f) {
    return std::find(a.begin(), a.end(), f) != a.end();
}

int main(int argc, char** argv) {
    std::vector<std::string> a(argv + 1, argv + argc);
    auto log = [](const std::string& s) { std::fprintf(stderr, "%s\n", s.c_str()); };
    try {
        if (a.size() >= 3 && a[0] == "--explode") {
            exploder::explode(a[1], a[2], has(a, "--dev-flash"), log);
            return 0;
        }
        if (a.size() >= 3 && a[0] == "--split") {
            pup::split(a[1], a[2], log);
            return 0;
        }
        if (a.size() >= 3 && a[0] == "--self") {
            bytes elf = sce::self_to_elf(read_file(a[1]));
            write_file(a[2], elf);
            return 0;
        }
        std::printf("ps3pupextractor (native CLI)\n"
                    "  --explode <pup> <out> [--dev-flash]\n"
                    "  --split   <pup> <out>\n"
                    "  --self    <in.self> <out.elf>\n");
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "ERROR: %s\n", e.what());
        return 1;
    }
}
