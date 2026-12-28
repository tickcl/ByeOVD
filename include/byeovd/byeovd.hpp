#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace byeovd {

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

template <class T>
class Checked {
    static_assert(!std::is_same_v<T, CheckError>);

public:
    Checked(T value) : state_(std::in_place_index<0>, std::move(value)) {}
    Checked(CheckError error) : state_(std::in_place_index<1>, error) {}

    [[nodiscard]] bool known() const noexcept { return state_.index() == 0; }

    [[nodiscard]] const T* value() const noexcept {
        return std::get_if<0>(&state_);
    }

    [[nodiscard]] const CheckError* error() const noexcept {
        return std::get_if<1>(&state_);
    }

private:
    std::variant<T, CheckError> state_;
};

enum class Verdict {
    detected,
    no_findings,
    inconclusive,
};

struct LoadedDriver {
    std::wstring reported_path;
    Checked<std::filesystem::path> file;
};

[[nodiscard]] Checked<std::vector<LoadedDriver>> enumerate_drivers() noexcept;

using Sha1Digest = std::array<std::uint8_t, 20>;
using Sha256Digest = std::array<std::uint8_t, 32>;

struct FileHashes {
    Checked<Sha256Digest> sha256;
    Checked<Sha256Digest> authentihash_sha256;
    Checked<Sha1Digest> authentihash_sha1;
    Checked<Sha1Digest> sha1;
};

[[nodiscard]] FileHashes hash_file(const std::filesystem::path& file) noexcept;

enum class DriverCategory { vulnerable, malicious };

enum class HashKind {
    file_sha256,
    authentihash_sha256,
    authentihash_sha1,
    file_sha1,
};

struct DatabaseMatch {
    std::string id;
    std::string name;
    DriverCategory category;
    bool verified;
    HashKind matched_by;
};

struct KnownHash {
    HashKind kind;
    std::string hex;
    std::string name;
    DriverCategory category;
};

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
    Checked<bool> revoked;
};

struct SignatureOptions {
    bool online_revocation = false;
};

[[nodiscard]] SignatureCheck verify_signature(
    const std::filesystem::path& file, SignatureOptions options = {}) noexcept;

enum class BlocklistState {
    enforced_by_hvci,
    enabled_in_registry,
    disabled_in_registry,
};

struct SystemState {
    Checked<bool> signature_enforcement;
    Checked<bool> test_signing;
    Checked<bool> hvci;
    Checked<BlocklistState> blocklist;
};

[[nodiscard]] SystemState query_system_state() noexcept;

struct DriverReport {
    std::wstring reported_path;
    Checked<std::filesystem::path> file;
    FileHashes hashes;
    Checked<std::optional<DatabaseMatch>> database;
    SignatureCheck signature;
    Verdict verdict;
};

struct Report {
    Checked<std::vector<DriverReport>> drivers;
    SystemState system_state;
    Verdict verdict;
};

[[nodiscard]] Checked<DriverReport> check_file(
    const std::filesystem::path& file,
    std::span<const KnownHash> additional = {},
    SignatureOptions signature = {}) noexcept;

enum class Action { log, callback, terminate };

struct ScanOptions {
    Action action = Action::log;
    std::function<void(std::string_view)> log;
    std::function<void(const Report&)> on_result;
    bool terminate_on_inconclusive = false;
    std::vector<KnownHash> additional;
    SignatureOptions signature;
};

inline constexpr std::uint32_t kTerminationExitCode = 0xB7E0D001;

[[nodiscard]] Report scan(const ScanOptions& options = {}) noexcept;

struct MonitorOptions {
    ScanOptions scan;
    std::chrono::milliseconds interval{5000};
};

class Monitor {
public:
    explicit Monitor(MonitorOptions options = {});
    ~Monitor();
    Monitor(const Monitor&) = delete;
    Monitor& operator=(const Monitor&) = delete;

    [[nodiscard]] bool start() noexcept;
    void stop() noexcept;
    void pause() noexcept;
    void resume() noexcept;
    void scan_now() noexcept;
    void set_interval(std::chrono::milliseconds interval) noexcept;
    [[nodiscard]] bool running() const noexcept;
    [[nodiscard]] bool paused() const noexcept;

private:
    struct State;
    std::shared_ptr<State> state_;
    std::mutex control_;
    std::thread worker_;
};

[[nodiscard]] std::string to_hex(std::span<const std::uint8_t> bytes);

[[nodiscard]] std::string_view version() noexcept;

}
