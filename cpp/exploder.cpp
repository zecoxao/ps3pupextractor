#include "exploder.hpp"
#include "pup.hpp"
#include "sce.hpp"
#include "crypto.hpp"
#include <filesystem>
#include <algorithm>
#include <cctype>

namespace fs = std::filesystem;

namespace ps3 { namespace exploder {

static std::string lower(std::string s) { for (auto& c : s) c = (char)std::tolower((unsigned char)c); return s; }
static bool ends_with(const std::string& s, const std::string& suf) {
    return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

static bool is_self_name(const std::string& name) {
    std::string n = lower(name);
    if (ends_with(n, ".elf")) return false;
    return ends_with(n, ".self") || ends_with(n, ".sprx") || ends_with(n, ".isoself")
        || ends_with(n, "ldr") || ends_with(n, "lv0");
}

static void decrypt_selfs_recursive(const std::string& root, const Log& log) {
    std::vector<std::string> files;
    for (auto& ent : fs::recursive_directory_iterator(root))
        if (ent.is_regular_file()) files.push_back(ent.path().string());
    for (const std::string& f : files) {
        std::string name = fs::path(f).filename().string();
        if (!is_self_name(name)) continue;
        try {
            bytes data = read_file(f);
            if (!sce::is_sce(data)) continue;
            if (be::u16(data, 0x0a) != 1) continue;  // header_type 1 == SELF only
            bytes elf = sce::self_to_elf(data);
            write_file(f + ".elf", elf);
            if (log) log("  " + f.substr(root.size() + (root.back() == '/' ? 0 : 1)) + " -> .elf");
        } catch (const std::exception& ex) { if (log) log("  FAIL " + name + ": " + ex.what()); }
    }
}

void explode(const std::string& pup_path, const std::string& out_dir, bool do_dev_flash, const Log& log) {
    // 1. split container
    pup::split(pup_path, out_dir, log);

    std::string tar_path = (fs::path(out_dir) / "update_files.tar").string();
    if (!fs::exists(tar_path)) {
        if (log) log("no update_files.tar; container-only PUP.");
        decrypt_selfs_recursive(out_dir, log);
        return;
    }

    // 2. untar update_files.tar
    std::string uf_dir = (fs::path(out_dir) / "update_files").string();
    make_dirs(uf_dir);
    if (log) log("\nUntar update_files.tar ...");
    int nf = tar::extract(read_file(tar_path), uf_dir);
    if (log) log("  " + std::to_string(nf) + " member(s)");

    // 3. unpkg each package (snapshot the listing first -- matches C# Directory.GetFiles)
    std::vector<std::string> uf_files;
    for (auto& ent : fs::directory_iterator(uf_dir))
        if (ent.is_regular_file()) uf_files.push_back(ent.path().string());
    for (const std::string& f : uf_files) {
        std::string name = fs::path(f).filename().string();
        bool is_dev = name.rfind("dev_flash", 0) == 0;
        bool is_pkg = ends_with(name, ".pkg");
        if (!is_dev && !is_pkg) continue;
        if (is_dev && !do_dev_flash) { if (log) log("  skip (dev_flash off): " + name); continue; }
        try {
            bytes pkg = read_file(f);
            if (!sce::is_sce(pkg)) { if (log) log("  not SCE: " + name); continue; }
            if (is_dev) {
                bytes content = sce::unpkg_content(pkg);
                int c = tar::extract(content, uf_dir);
                if (log) log("  unpkg+untar " + name + ": " + std::to_string(c) + " file(s)");
            } else {
                std::string stem = name.substr(0, name.size() - 4);  // strip .pkg
                std::string pdir = (fs::path(uf_dir) / stem).string();
                make_dirs(pdir);
                bytes content = sce::unpkg_content(pkg);
                write_file((fs::path(pdir) / "content").string(), content);
                if (name == "CORE_OS_PACKAGE.pkg") {
                    auto items = sce::cos_unpack(content);
                    for (auto& kv : items) write_file((fs::path(pdir) / kv.first).string(), kv.second);
                    if (log) log("  unpkg+cosunpkg " + name + ": " + std::to_string(items.size()) + " component(s)");
                } else if (log) log("  unpkg " + name);
            }
        } catch (const std::exception& ex) { if (log) log("  ERROR " + name + ": " + ex.what()); }
    }

    // 4. SELF -> ELF (everything, recursively)
    if (log) log("\nDecrypt SELF -> ELF ...");
    decrypt_selfs_recursive(out_dir, log);
    if (log) log("\nExplode complete.");
}

}} // namespace ps3::exploder
