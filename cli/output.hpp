// Text and JSON rendering of the results. Anything that could not be checked is
// written as "unknown", never omitted or shown as a negative.
#pragma once

#include <byeovd/byeovd.hpp>
#include <filesystem>
#include <ostream>

namespace byeovd::cli {

// Lists drivers that are detected or inconclusive, or all of them.
void print_text(std::ostream& out, const Report& report, bool all);
void print_json(std::ostream& out, const Report& report);
// Hashes, database answer and signature of one file.
void print_file(std::ostream& out, const std::filesystem::path& file,
                const ScanOptions& options);

}  // namespace byeovd::cli
