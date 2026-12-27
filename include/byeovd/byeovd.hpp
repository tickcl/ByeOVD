// ByeOVD: detection of vulnerable and malicious drivers on Windows x64.
// SPDX-License-Identifier: MIT
#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace byeovd {

// The step of a scan that produced an error.
enum class Stage {
    enumeration,
    path_resolution,
    hashing,
    database,
    signature,
    system_state,
};

struct CheckError {
    Stage stage;
    std::uint32_t win32_code;
};

// Outcome of one check: either a value or the reason it is unknown.
// There is deliberately no conversion to bool and no default value, so a
// failed check cannot be read as a negative result by accident.
template <class T>
class Checked {
    static_assert(!std::is_same_v<T, CheckError>);

public:
    Checked(T value) : state_(std::in_place_index<0>, std::move(value)) {}
    Checked(CheckError error) : state_(std::in_place_index<1>, error) {}

    [[nodiscard]] bool known() const noexcept { return state_.index() == 0; }

    // Null when the check failed.
    [[nodiscard]] const T* value() const noexcept {
        return std::get_if<0>(&state_);
    }

    // Null when the check succeeded.
    [[nodiscard]] const CheckError* error() const noexcept {
        return std::get_if<1>(&state_);
    }

private:
    std::variant<T, CheckError> state_;
};

// Result of a whole scan. "no_findings" requires every check to have run.
enum class Verdict {
    detected,
    no_findings,
    inconclusive,
};

// A kernel image that was loaded at the time of the call.
struct LoadedDriver {
    // As reported by the kernel. Empty if it could not be read.
    std::wstring reported_path;
    // An existing file on disk, or why none could be determined. The file on
    // disk is not necessarily the image in memory: it can be replaced after
    // the driver is loaded.
    Checked<std::filesystem::path> file;
};

// Lists loaded kernel images. Needs no elevation. Drivers that are manually
// mapped or already unloaded are not reported.
[[nodiscard]] Checked<std::vector<LoadedDriver>> enumerate_drivers() noexcept;

using Sha1Digest = std::array<std::uint8_t, 20>;
using Sha256Digest = std::array<std::uint8_t, 32>;

struct FileHashes {
    // Hash of the file bytes.
    Checked<Sha256Digest> sha256;
    // Authenticode hashes of a PE image. Unknown for anything else.
    Checked<Sha256Digest> authentihash_sha256;
    Checked<Sha1Digest> authentihash_sha1;
    // Some database records list only the SHA1 of the file.
    Checked<Sha1Digest> sha1;
};

// All hashes are computed through one handle that blocks writers.
[[nodiscard]] FileHashes hash_file(const std::filesystem::path& file) noexcept;

enum class DriverCategory { vulnerable, malicious };

enum class HashKind {
    file_sha256,
    authentihash_sha256,
    authentihash_sha1,
    file_sha1,
};

struct DatabaseMatch {
    std::string id;    // LOLDrivers record id, empty for integrator entries
    std::string name;  // for display only, never used for matching
    DriverCategory category;
    bool verified;  // whether LOLDrivers marks the record as verified
    HashKind matched_by;
};

// An entry the integrator adds on top of the embedded database.
struct KnownHash {
    HashKind kind;
    std::string hex;
    std::string name;
    DriverCategory category;
};

// An empty optional means every hash was computed and none is listed. If a
// hash is missing and the others do not match, the result is an error.
[[nodiscard]] Checked<std::optional<DatabaseMatch>> match_database(
    const FileHashes& hashes,
    std::span<const KnownHash> additional = {}) noexcept;

enum class SignatureStatus { trusted, unsigned_file, untrusted };
enum class SignatureSource { none, embedded, catalog };

struct Signature {
    SignatureStatus status;
    SignatureSource source;
};

struct SignatureCheck {
    Checked<Signature> signature;
    // Only answered for a signature that is trusted or was found revoked.
    Checked<bool> revoked;
};

struct SignatureOptions {
    // By default revocation is answered from the local cache only and no
    // network traffic is generated.
    bool online_revocation = false;
};

// User mode Authenticode policy. The kernel applies its own signing rules, so
// "trusted" does not mean the driver would load, and the reverse.
[[nodiscard]] SignatureCheck verify_signature(
    const std::filesystem::path& file, SignatureOptions options = {}) noexcept;

enum class BlocklistState {
    enforced_by_hvci,
    // Read from an undocumented registry value: configuration, not proof.
    enabled_in_registry,
    disabled_in_registry,
};

struct SystemState {
    Checked<bool> signature_enforcement;  // DSE
    Checked<bool> test_signing;
    Checked<bool> hvci;  // enforced, audit mode does not count
    Checked<BlocklistState> blocklist;
};

// What Windows reports about itself. Needs no elevation. Code already running
// in the kernel can falsify these answers.
[[nodiscard]] SystemState query_system_state() noexcept;

struct DriverReport {
    std::wstring reported_path;
    Checked<std::filesystem::path> file;
    // Without a file every check below carries the reason it is missing.
    FileHashes hashes;
    Checked<std::optional<DatabaseMatch>> database;
    SignatureCheck signature;
    Verdict verdict;
};

struct Report {
    Checked<std::vector<DriverReport>> drivers;
    // Reported alongside; it does not change the verdict.
    SystemState system_state;
    Verdict verdict;
};

enum class Action {
    log,
    callback,  // log, then pass the report to on_result
    terminate  // as callback, then end the host process on a detection
};

struct ScanOptions {
    Action action = Action::log;
    // UTF-8 lines. Written to stderr when empty.
    std::function<void(std::string_view)> log;
    std::function<void(const Report&)> on_result;
    // Ordinary machines are often inconclusive, so this ends the host often.
    bool terminate_on_inconclusive = false;
    std::vector<KnownHash> additional;
    SignatureOptions signature;
};

inline constexpr std::uint32_t kTerminationExitCode = 0xB7E0D001;

// Checks every loaded driver and applies the action.
[[nodiscard]] Report scan(const ScanOptions& options = {}) noexcept;

// Lower case hexadecimal.
[[nodiscard]] std::string to_hex(std::span<const std::uint8_t> bytes);

[[nodiscard]] std::string_view version() noexcept;

}  // namespace byeovd
