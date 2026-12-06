#pragma once
#include "crypto.hpp"
#include <string>
#include <fstream>
#include <filesystem>
#include <functional>
#include <iterator>

namespace ps3 {

using Log = std::function<void(const std::string&)>;

inline bytes read_file(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    return bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
inline void write_file(const std::string& p, const uint8_t* d, size_t n) {
    std::ofstream f(p, std::ios::binary);
    if (n) f.write((const char*)d, (std::streamsize)n);
}
inline void write_file(const std::string& p, const bytes& d) { write_file(p, d.data(), d.size()); }
inline void make_dirs(const std::filesystem::path& p) {
    std::error_code ec; if (!p.empty()) std::filesystem::create_directories(p, ec);
}

} // namespace ps3
