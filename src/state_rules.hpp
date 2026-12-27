// Turns raw system values into the public state, kept apart from the queries so
// every combination can be tested.
#pragma once

#include <byeovd/byeovd.hpp>
#include <cstdint>
#include <optional>

namespace byeovd::detail {

// `options` is SYSTEM_CODEINTEGRITY_INFORMATION::CodeIntegrityOptions.
// `blocklist_value` is the registry value, an error if it could not be read.
[[nodiscard]] SystemState interpret_system_state(
    const Checked<std::uint32_t>& options,
    const Checked<std::uint32_t>& blocklist_value) noexcept;

}  // namespace byeovd::detail
