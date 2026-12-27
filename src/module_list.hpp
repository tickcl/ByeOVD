// Parser for the SystemModuleInformation buffer. The layout is not documented
// by Microsoft, so every access is bounds checked and all knowledge of it
// stays in this module.
#pragma once

#include <byeovd/byeovd.hpp>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace byeovd::detail {

struct ModuleEntry {
    void* section;
    void* mapped_base;
    void* image_base;
    std::uint32_t image_size;
    std::uint32_t flags;
    std::uint16_t load_order_index;
    std::uint16_t init_order_index;
    std::uint16_t load_count;
    std::uint16_t offset_to_file_name;
    char full_path_name[256];
};
static_assert(sizeof(ModuleEntry) == 296);

// The entry count is a 32-bit value padded to the alignment of the entries.
inline constexpr std::size_t kModuleListHeaderSize = 8;

// Returns the kernel paths exactly as reported (system ANSI code page).
// An empty string marks an entry whose path could not be read. A truncated or
// empty list is an error, never a shorter list.
[[nodiscard]] Checked<std::vector<std::string>> parse_module_list(
    std::span<const std::byte> buffer);

}  // namespace byeovd::detail
