// PS3 PUP container split, ported from Explode.cs Pup.
#pragma once
#include "util.hpp"
#include <string>

namespace ps3 { namespace pup {
std::string id_name(uint64_t id);
void split(const std::string& pup_path, const std::string& out_dir, const Log& log);
}} // namespace ps3::pup
