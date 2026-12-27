// Every check reads a file through a handle opened here, so writers are
// blocked while it is inspected.
#pragma once

#include <windows.h>

#include <filesystem>
#include <memory>

namespace byeovd::detail {

struct HandleCloser {
    void operator()(HANDLE handle) const noexcept { CloseHandle(handle); }
};
using UniqueFile = std::unique_ptr<void, HandleCloser>;

// Null on failure, with the reason in GetLastError.
inline UniqueFile open_for_inspection(
    const std::filesystem::path& file) noexcept {
    const HANDLE handle = CreateFileW(
        file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    return UniqueFile{handle == INVALID_HANDLE_VALUE ? nullptr : handle};
}

}  // namespace byeovd::detail
