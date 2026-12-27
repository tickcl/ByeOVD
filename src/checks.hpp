// Checks on an already opened file, so that a scan hashes and verifies the same
// bytes through one handle.
#pragma once

#include <windows.h>

#include <byeovd/byeovd.hpp>
#include <filesystem>

namespace byeovd::detail {

[[nodiscard]] FileHashes hash_open_file(HANDLE file);
[[nodiscard]] FileHashes unknown_hashes(const CheckError& error) noexcept;

[[nodiscard]] SignatureCheck verify_open_file(const std::filesystem::path& path,
                                              HANDLE file,
                                              const SignatureOptions& options);
[[nodiscard]] SignatureCheck unknown_signature(
    const CheckError& error) noexcept;

}  // namespace byeovd::detail
