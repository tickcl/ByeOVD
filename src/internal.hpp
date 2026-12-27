#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <winternl.h>

#include <array>
#include <byeovd/byeovd.hpp>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace byeovd::detail {

struct HandleCloser {
    void operator()(HANDLE handle) const noexcept { CloseHandle(handle); }
};
using UniqueFile = std::unique_ptr<void, HandleCloser>;

inline UniqueFile open_for_inspection(
    const std::filesystem::path& file) noexcept {
    const HANDLE handle = CreateFileW(
        file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    return UniqueFile{handle == INVALID_HANDLE_VALUE ? nullptr : handle};
}

struct NtResult {
    std::uint32_t error;
    NTSTATUS status;
    ULONG length;
};

inline NtResult query_system_information(int information_class, void* buffer,
                                         ULONG size) noexcept {
    using Query = NTSTATUS(NTAPI*)(int, PVOID, ULONG, PULONG);
    using ToDosError = ULONG(NTAPI*)(NTSTATUS);

    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return {GetLastError(), 0, 0};
    }
    const auto query = reinterpret_cast<Query>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    const auto to_dos_error = reinterpret_cast<ToDosError>(
        GetProcAddress(ntdll, "RtlNtStatusToDosError"));
    if (query == nullptr || to_dos_error == nullptr) {
        return {ERROR_PROC_NOT_FOUND, 0, 0};
    }
    ULONG length = 0;
    const NTSTATUS status = query(information_class, buffer, size, &length);
    return {status >= 0 ? ERROR_SUCCESS : to_dos_error(status), status, length};
}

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

inline constexpr std::size_t kModuleListHeaderSize = 8;

[[nodiscard]] Checked<std::vector<std::string>> parse_module_list(
    std::span<const std::byte> buffer);

struct VolumeMapping {
    std::wstring device;
    std::wstring drive;
};

struct SystemPaths {
    std::wstring windows_directory;
    std::vector<VolumeMapping> volumes;
};

[[nodiscard]] Checked<std::filesystem::path> resolve_kernel_path(
    std::wstring_view reported, const SystemPaths& system);

struct Record {
    std::string_view id;
    std::string_view name;
    DriverCategory category;
    bool verified;
};

template <std::size_t N>
struct HashEntry {
    std::array<std::uint8_t, N> hash;
    std::uint16_t record;
};

struct Database {
    std::span<const Record> records;
    std::span<const HashEntry<32>> file_sha256;
    std::span<const HashEntry<32>> authentihash_sha256;
    std::span<const HashEntry<20>> authentihash_sha1;
    std::span<const HashEntry<20>> file_sha1;
};

[[nodiscard]] const Database& embedded_database() noexcept;

[[nodiscard]] Checked<std::optional<DatabaseMatch>> match_hashes(
    const Database& database, const FileHashes& hashes,
    std::span<const KnownHash> additional);

[[nodiscard]] FileHashes hash_open_file(HANDLE file);
[[nodiscard]] FileHashes unknown_hashes(const CheckError& error) noexcept;

enum class TrustOutcome {
    trusted,
    no_signature,
    untrusted,
    revoked,
    failed,
};

[[nodiscard]] TrustOutcome classify_trust(LONG result,
                                          DWORD last_error) noexcept;
[[nodiscard]] Checked<bool> classify_revocation(
    LONG result, std::optional<DWORD> chain_status) noexcept;

[[nodiscard]] SignatureCheck verify_open_file(const std::filesystem::path& path,
                                              HANDLE file,
                                              const SignatureOptions& options);
[[nodiscard]] SignatureCheck unknown_signature(
    const CheckError& error) noexcept;

[[nodiscard]] SystemState interpret_system_state(
    const Checked<std::uint32_t>& options,
    const Checked<std::uint32_t>& blocklist_value) noexcept;

[[nodiscard]] Verdict judge_driver(const DriverReport& driver) noexcept;
[[nodiscard]] Verdict judge_report(
    const Checked<std::vector<DriverReport>>& drivers) noexcept;
void apply_policy(const Report& report, const ScanOptions& options,
                  const std::function<void()>& terminate) noexcept;

struct FileStamp {
    std::uint64_t size;
    std::uint64_t written;
    bool operator==(const FileStamp&) const = default;
};

struct MonitorProbes {
    std::function<Checked<std::vector<LoadedDriver>>()> enumerate;
    std::function<std::optional<FileStamp>(const std::filesystem::path&)> stamp;
    std::function<DriverReport(const LoadedDriver&)> check;
};

class MonitorMemory {
public:
    [[nodiscard]] std::optional<Checked<std::vector<DriverReport>>> next(
        const MonitorProbes& probes, const std::function<bool()>& cancelled);

private:
    struct Seen {
        std::optional<FileStamp> stamp;
        bool settled;
        Verdict verdict;
    };

    std::map<std::wstring, Seen> seen_;
    bool list_failed_ = false;
};

[[nodiscard]] DriverReport check_driver(const LoadedDriver& driver,
                                        const ScanOptions& options);
[[noreturn]] void terminate_host() noexcept;

}
