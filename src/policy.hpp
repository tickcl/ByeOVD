// Verdicts and actions, separate from collection so they can be tested with
// made-up reports and a fake terminate.
#pragma once

#include <byeovd/byeovd.hpp>
#include <functional>

namespace byeovd::detail {

[[nodiscard]] Verdict judge_driver(const DriverReport& driver) noexcept;
[[nodiscard]] Verdict judge_report(
    const Checked<std::vector<DriverReport>>& drivers) noexcept;

// `terminate` is injected. In the library it ends the process and never
// returns.
void apply_policy(const Report& report, const ScanOptions& options,
                  const std::function<void()>& terminate) noexcept;

}  // namespace byeovd::detail
