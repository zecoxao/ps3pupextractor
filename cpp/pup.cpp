#include "pup.hpp"
#include "crypto.hpp"
#include <stdexcept>
#include <filesystem>
#include <cstdio>

namespace fs = std::filesystem;

namespace ps3 { namespace pup {

std::string id_name(uint64_t id) {
    switch (id) {
        case 0x100: return "version.txt";
        case 0x101: return "license.xml";
        case 0x102: return "promo_flags.txt";
        case 0x103: return "update_flags.txt";
        case 0x104: return "patch_build.txt";
        case 0x200: return "ps3swu.self";
        case 0x201: return "vsh.tar";
        case 0x202: return "dots.txt";
        case 0x203: return "patch_data.pkg";
        case 0x300: return "update_files.tar";
        case 0x501: return "spkg_hdr.tar";
        case 0x601: return "ps3swu2.self";
        default: { char b[32]; std::snprintf(b, sizeof b, "0x%llX.bin", (unsigned long long)id); return b; }
    }
}

void split(const std::string& pup_path, const std::string& out_dir, const Log& log) {
    bytes f = read_file(pup_path);
    if (f.size() < 0x30) throw std::runtime_error("file too small");
    if (!(f[0] == 'S' && f[1] == 'C' && f[2] == 'E' && f[3] == 'U' && f[4] == 'F'))
        throw std::runtime_error("not a PUP (bad 'SCEUF' magic)");

    uint64_t img_ver = be::u64(f, 0x10);
    uint64_t n = be::u64(f, 0x18);
    if (n == 0 || n > 4096) throw std::runtime_error("implausible file count " + std::to_string(n));
    if (log) log("PUP: build " + std::to_string(img_ver) + ", " + std::to_string(n) + " section(s)");

    size_t tbl = 0x30;
    make_dirs(out_dir);
    for (uint64_t i = 0; i < n; i++) {
        size_t eo = tbl + 0x20 * i;
        uint64_t id = be::u64(f, eo);
        uint64_t offset = be::u64(f, eo + 8);
        uint64_t size = be::u64(f, eo + 0x10);
        std::string name = id_name(id);
        write_file((fs::path(out_dir) / name).string(), f.data() + offset, (size_t)size);
        if (log) { char sz[24]; std::snprintf(sz, sizeof sz, "0x%llX", (unsigned long long)size);
                   log("  [" + std::to_string(i) + "] " + name + " " + sz); }
    }
}

}} // namespace ps3::pup
