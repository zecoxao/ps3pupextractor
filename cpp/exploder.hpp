// Full pupexplode pipeline (split -> untar -> unpkg -> cosunpkg -> SELF->ELF).
#pragma once
#include "util.hpp"
#include <string>

namespace ps3 { namespace exploder {
void explode(const std::string& pup_path, const std::string& out_dir, bool do_dev_flash, const Log& log);
}} // namespace ps3::exploder
