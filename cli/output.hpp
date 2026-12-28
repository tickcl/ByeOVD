#pragma once

#include <byeovd/byeovd.hpp>
#include <ostream>
#include <span>

namespace byeovd::cli {

void print_text(std::ostream& out, const Report& report, bool all);
void print_json(std::ostream& out, const Report& report);
void print_file(std::ostream& out, const DriverReport& report);
void print_files_json(std::ostream& out, std::span<const DriverReport> files,
                      Verdict verdict);

}
