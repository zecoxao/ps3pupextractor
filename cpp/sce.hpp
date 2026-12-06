// SCE/SELF/PKG decrypt + ELF reconstruction + cosunpkg + tar. Ported from Sce.cs.
#pragma once
#include "crypto.hpp"
#include <string>
#include <vector>
#include <utility>

namespace ps3 {

namespace sce {
    bool is_sce(const bytes& b);
    // Decrypt a SELF/PKG SCE in place; false if no key matched (and it needed one).
    bool decrypt_in_place(bytes& buf, bool is_pkg);
    // unpkg.c content extraction (buf decrypted in place).
    bytes unpkg_content(bytes& pkg);
    // cosunpkg.c: (name, data) components.
    std::vector<std::pair<std::string, bytes>> cos_unpack(const bytes& pkg);
    // unself.c: SELF -> ELF (self is taken by value; decrypted/mutated internally).
    bytes self_to_elf(bytes self);
}

namespace tar {
    int extract(const bytes& t, const std::string& out_dir);  // returns regular-file count
}

} // namespace ps3
