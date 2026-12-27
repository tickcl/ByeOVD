// Turns a path reported by the kernel into a Win32 path. Pure string work:
// nothing here touches the file system.
#pragma once

#include <byeovd/byeovd.hpp>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace byeovd::detail {

struct VolumeMapping {
    std::wstring device;  // \Device\HarddiskVolume3
    std::wstring drive;   // C:
};

struct SystemPaths {
    std::wstring windows_directory;  // C:\Windows
    std::vector<VolumeMapping> volumes;
};

// Unknown forms, network paths and bare file names are errors: guessing a
// location could make the scanner check a different file than the loaded one.
[[nodiscard]] Checked<std::filesystem::path> resolve_kernel_path(
    std::wstring_view reported, const SystemPaths& system);

}  // namespace byeovd::detail
