// SELF/PKG keysets, ported from Keys.cs (data codegen'd by gen_ps3keys.py).
#pragma once
#include "crypto.hpp"
#include <vector>
#include <string>

namespace ps3 {

struct Keyset { bytes erk, riv; };

inline bytes hexb(const std::string& h) {
    bytes o; o.reserve(h.size() / 2);
    auto nib = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
    for (size_t i = 0; i + 1 < h.size(); i += 2) o.push_back((uint8_t)((nib(h[i]) << 4) | nib(h[i + 1])));
    return o;
}

namespace keys {
    const std::vector<Keyset>& self_keys(int self_type);  // 1=LV0 2=LV1 3=LV2 4=APP 5=ISO 6=LDR; empty otherwise
    const std::vector<Keyset>& pkg_keys();
}

} // namespace ps3
