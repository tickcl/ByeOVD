// ByeOVD: detection of vulnerable and malicious drivers on Windows x64.
// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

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

[[nodiscard]] std::string_view version() noexcept;

}  // namespace byeovd
