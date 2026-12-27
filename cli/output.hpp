#pragma once

#include <byeovd/byeovd.hpp>
#include <filesystem>
#include <ostream>

namespace byeovd::cli {

void print_text(std::ostream& out, const Report& report, bool all);
void print_json(std::ostream& out, const Report& report);
void print_file(std::ostream& out, const std::filesystem::path& file,
                const ScanOptions& options);

}
