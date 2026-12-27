// ByeOVD: detection of vulnerable and malicious drivers on Windows x64.
// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <filesystem>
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

[[nodiscard]] std::string_view version() noexcept;

}  // namespace byeovd
