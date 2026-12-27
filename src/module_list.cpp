#include "module_list.hpp"

#include <windows.h>

#include <algorithm>
#include <cstring>

namespace byeovd::detail {
namespace {

CheckError bad_list(std::uint32_t code) {
    return CheckError{Stage::enumeration, code};
}

std::string read_path(const ModuleEntry& entry) {
    const char* begin = entry.full_path_name;
    const char* end = begin + sizeof(entry.full_path_name);
    const char* terminator = std::find(begin, end, '\0');
    // No terminator means the path was cut. A cut path may name another file.
    return terminator == end ? std::string{} : std::string{begin, terminator};
}

}  // namespace

Checked<std::vector<std::string>> parse_module_list(
    std::span<const std::byte> buffer) {
    if (buffer.size() < kModuleListHeaderSize) {
        return bad_list(ERROR_INVALID_DATA);
    }
    std::uint32_t count = 0;
    std::memcpy(&count, buffer.data(), sizeof(count));

    const std::size_t capacity =
        (buffer.size() - kModuleListHeaderSize) / sizeof(ModuleEntry);
    // A running system always has modules, so zero is a failure too.
    if (count == 0 || count > capacity) {
        return bad_list(ERROR_INVALID_DATA);
    }

    std::vector<std::string> paths;
    paths.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        ModuleEntry entry;
        std::memcpy(
            &entry,
            buffer.data() + kModuleListHeaderSize + i * sizeof(ModuleEntry),
            sizeof(entry));
        paths.push_back(read_path(entry));
    }
    return paths;
}

}  // namespace byeovd::detail
