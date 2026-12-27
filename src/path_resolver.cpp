#include "path_resolver.hpp"

#include <windows.h>

#include <optional>

namespace byeovd::detail {
namespace {

bool starts_with_no_case(std::wstring_view text, std::wstring_view prefix) {
    return text.size() >= prefix.size() &&
           CompareStringOrdinal(text.data(), static_cast<int>(prefix.size()),
                                prefix.data(), static_cast<int>(prefix.size()),
                                TRUE) == CSTR_EQUAL;
}

bool is_drive_path(std::wstring_view path) {
    return path.size() > 3 && path[1] == L':' && path[2] == L'\\';
}

std::optional<std::wstring> join(std::wstring_view base,
                                 std::wstring_view rest) {
    if (rest.empty()) {
        return std::nullopt;
    }
    return std::wstring{base} + L'\\' + std::wstring{rest};
}

std::optional<std::wstring> from_device_path(std::wstring_view path,
                                             const SystemPaths& system) {
    for (const VolumeMapping& volume : system.volumes) {
        // Require the separator so Volume1 does not match Volume10.
        const std::wstring prefix = volume.device + L'\\';
        if (starts_with_no_case(path, prefix)) {
            return join(volume.drive, path.substr(prefix.size()));
        }
    }
    return std::nullopt;
}

std::optional<std::wstring> to_win32_path(std::wstring_view path,
                                          const SystemPaths& system) {
    constexpr std::wstring_view kSystemRoot = L"\\SystemRoot\\";
    constexpr std::wstring_view kObjectPrefix = L"\\??\\";
    constexpr std::wstring_view kDevice = L"\\Device\\";
    constexpr std::wstring_view kSystem32 = L"System32\\";

    if (starts_with_no_case(path, kSystemRoot)) {
        return join(system.windows_directory, path.substr(kSystemRoot.size()));
    }
    if (starts_with_no_case(path, kObjectPrefix)) {
        const std::wstring_view rest = path.substr(kObjectPrefix.size());
        if (!is_drive_path(rest)) {
            return std::nullopt;
        }
        return std::wstring{rest};
    }
    if (starts_with_no_case(path, kDevice)) {
        return from_device_path(path, system);
    }
    if (is_drive_path(path)) {
        return std::wstring{path};
    }
    if (starts_with_no_case(path, kSystem32)) {
        return join(system.windows_directory, path);
    }
    // Rooted on the system drive. A second backslash would be a UNC path.
    if (path.size() > 1 && path[0] == L'\\' && path[1] != L'\\' &&
        system.windows_directory.size() > 1) {
        return system.windows_directory.substr(0, 2) + std::wstring{path};
    }
    return std::nullopt;
}

}  // namespace

Checked<std::filesystem::path> resolve_kernel_path(std::wstring_view reported,
                                                   const SystemPaths& system) {
    std::optional<std::wstring> path = to_win32_path(reported, system);
    if (!path) {
        return CheckError{Stage::path_resolution, ERROR_BAD_PATHNAME};
    }
    return std::filesystem::path{std::move(*path)};
}

}  // namespace byeovd::detail
