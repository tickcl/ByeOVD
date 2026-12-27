#include <windows.h>
#include <winternl.h>

#include <array>
#include <byeovd/byeovd.hpp>
#include <new>

#include "module_list.hpp"
#include "path_resolver.hpp"

namespace byeovd {
namespace {

constexpr int kSystemModuleInformation = 11;
constexpr NTSTATUS kInfoLengthMismatch = static_cast<NTSTATUS>(0xC0000004L);
constexpr int kMaxQueryAttempts = 5;
// Room for drivers loaded between the size query and the read.
constexpr ULONG kBufferSlack = 16 * 1024;

using QuerySystemInformation = NTSTATUS(NTAPI*)(int, PVOID, ULONG, PULONG);
using StatusToDosError = ULONG(NTAPI*)(NTSTATUS);

CheckError enumeration_error(DWORD code) {
    return CheckError{Stage::enumeration, code};
}

Checked<std::vector<std::byte>> query_module_list() {
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return enumeration_error(GetLastError());
    }
    const auto query = reinterpret_cast<QuerySystemInformation>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    const auto to_dos_error = reinterpret_cast<StatusToDosError>(
        GetProcAddress(ntdll, "RtlNtStatusToDosError"));
    if (query == nullptr || to_dos_error == nullptr) {
        return enumeration_error(ERROR_PROC_NOT_FOUND);
    }

    std::vector<std::byte> buffer(kBufferSlack);
    for (int attempt = 0; attempt < kMaxQueryAttempts; ++attempt) {
        ULONG needed = 0;
        const NTSTATUS status =
            query(kSystemModuleInformation, buffer.data(),
                  static_cast<ULONG>(buffer.size()), &needed);
        if (status >= 0) {
            return buffer;
        }
        if (status != kInfoLengthMismatch) {
            return enumeration_error(to_dos_error(status));
        }
        buffer.resize(static_cast<std::size_t>(needed) + kBufferSlack);
    }
    return enumeration_error(ERROR_INSUFFICIENT_BUFFER);
}

std::vector<detail::VolumeMapping> volume_mappings() {
    std::vector<detail::VolumeMapping> mappings;
    const DWORD drives = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((drives & (1u << i)) == 0) {
            continue;
        }
        const std::wstring drive{static_cast<wchar_t>(L'A' + i), L':'};
        std::array<wchar_t, MAX_PATH> target{};
        // A drive that cannot be queried only leaves its paths unresolved.
        if (QueryDosDeviceW(drive.c_str(), target.data(),
                            static_cast<DWORD>(target.size())) != 0) {
            mappings.push_back({target.data(), drive});
        }
    }
    return mappings;
}

Checked<detail::SystemPaths> system_paths() {
    std::array<wchar_t, MAX_PATH> windows{};
    const UINT length = GetSystemWindowsDirectoryW(
        windows.data(), static_cast<UINT>(windows.size()));
    if (length == 0 || length >= windows.size()) {
        return CheckError{Stage::path_resolution, GetLastError()};
    }
    return detail::SystemPaths{{windows.data(), length}, volume_mappings()};
}

// The kernel reports paths in the system ANSI code page. Characters that do not
// survive the conversion give a path that does not exist, which is reported as
// unknown.
std::wstring widen(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int size = static_cast<int>(text.size());
    const int length =
        MultiByteToWideChar(CP_ACP, 0, text.data(), size, nullptr, 0);
    std::wstring wide(static_cast<std::size_t>(length), L'\0');
    MultiByteToWideChar(CP_ACP, 0, text.data(), size, wide.data(), length);
    return wide;
}

Checked<std::filesystem::path> locate_file(
    const std::wstring& reported, const Checked<detail::SystemPaths>& system) {
    if (!system.known()) {
        return *system.error();
    }
    auto path = detail::resolve_kernel_path(reported, *system.value());
    if (!path.known()) {
        return path;
    }
    const DWORD attributes = GetFileAttributesW(path.value()->c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        return CheckError{Stage::path_resolution, GetLastError()};
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return CheckError{Stage::path_resolution, ERROR_FILE_NOT_FOUND};
    }
    return path;
}

}  // namespace

Checked<std::vector<LoadedDriver>> enumerate_drivers() noexcept {
    try {
        const auto buffer = query_module_list();
        if (!buffer.known()) {
            return *buffer.error();
        }
        const auto reported = detail::parse_module_list(*buffer.value());
        if (!reported.known()) {
            return *reported.error();
        }
        const auto system = system_paths();

        std::vector<LoadedDriver> drivers;
        drivers.reserve(reported.value()->size());
        for (const std::string& narrow : *reported.value()) {
            std::wstring path = widen(narrow);
            auto file = locate_file(path, system);
            drivers.push_back({std::move(path), std::move(file)});
        }
        return drivers;
    } catch (const std::bad_alloc&) {
        return enumeration_error(ERROR_NOT_ENOUGH_MEMORY);
    } catch (...) {
        return enumeration_error(ERROR_UNHANDLED_EXCEPTION);
    }
}

}  // namespace byeovd
