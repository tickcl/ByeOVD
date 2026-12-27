#include "policy.hpp"

#include <cstdio>
#include <string>

namespace byeovd::detail {
namespace {

bool is_detection(const DriverReport& driver) noexcept {
    const auto* database = driver.database.value();
    const auto* signature = driver.signature.signature.value();
    const bool* revoked = driver.signature.revoked.value();
    return (database != nullptr && database->has_value()) ||
           (signature != nullptr &&
            signature->status != SignatureStatus::trusted) ||
           (revoked != nullptr && *revoked);
}

bool is_complete(const DriverReport& driver) noexcept {
    return driver.file.known() && driver.database.known() &&
           driver.signature.signature.known() &&
           driver.signature.revoked.known();
}

std::string to_utf8(const std::wstring& text) {
    const std::u8string utf8 = std::filesystem::path{text}.u8string();
    return {utf8.begin(), utf8.end()};
}

std::string reason(const CheckError* error) {
    return " (error " + std::to_string(error->win32_code) + ")";
}

// Everything that keeps a driver from being without findings.
std::string describe(const DriverReport& driver) {
    std::string text;
    if (!driver.file.known()) {
        return " file unknown" + reason(driver.file.error());
    }
    if (!driver.database.known()) {
        text += " database unknown" + reason(driver.database.error());
    } else if (driver.database.value()->has_value()) {
        const DatabaseMatch& match = **driver.database.value();
        text += match.category == DriverCategory::malicious ? " malicious"
                                                            : " vulnerable";
        text += " [" + match.name + " " + match.id + "]";
    }
    const auto& signature = driver.signature.signature;
    if (!signature.known()) {
        text += " signature unknown" + reason(signature.error());
    } else if (signature.value()->status == SignatureStatus::unsigned_file) {
        text += " unsigned";
    } else {
        const bool* revoked = driver.signature.revoked.value();
        if (revoked != nullptr && *revoked) {
            text += " revoked";
        } else if (signature.value()->status == SignatureStatus::untrusted) {
            text += " untrusted signature";
        } else if (revoked == nullptr) {
            text += " revocation unknown";
        }
    }
    return text;
}

const char* name_of(Verdict verdict) noexcept {
    switch (verdict) {
        case Verdict::detected:
            return "detected";
        case Verdict::no_findings:
            return "no findings";
        case Verdict::inconclusive:
            return "inconclusive";
    }
    return "inconclusive";
}

void write_line(const ScanOptions& options, const std::string& line) {
    if (options.log) {
        options.log(line);
    } else {
        std::fprintf(stderr, "byeovd: %s\n", line.c_str());
    }
}

void log_report(const Report& report, const ScanOptions& options) {
    if (!report.drivers.known()) {
        write_line(options,
                   "driver list unknown" + reason(report.drivers.error()));
    } else {
        for (const DriverReport& driver : *report.drivers.value()) {
            if (driver.verdict != Verdict::no_findings) {
                write_line(options, std::string{name_of(driver.verdict)} +
                                        ": " + to_utf8(driver.reported_path) +
                                        describe(driver));
            }
        }
    }
    write_line(options, std::string{"scan result: "} + name_of(report.verdict));
}

}  // namespace

Verdict judge_driver(const DriverReport& driver) noexcept {
    if (is_detection(driver)) {
        return Verdict::detected;
    }
    return is_complete(driver) ? Verdict::no_findings : Verdict::inconclusive;
}

Verdict judge_report(
    const Checked<std::vector<DriverReport>>& drivers) noexcept {
    // No list, or an empty one, means nothing was checked.
    if (!drivers.known() || drivers.value()->empty()) {
        return Verdict::inconclusive;
    }
    Verdict verdict = Verdict::no_findings;
    for (const DriverReport& driver : *drivers.value()) {
        if (driver.verdict == Verdict::detected) {
            return Verdict::detected;
        }
        if (driver.verdict == Verdict::inconclusive) {
            verdict = Verdict::inconclusive;
        }
    }
    return verdict;
}

void apply_policy(const Report& report, const ScanOptions& options,
                  const std::function<void()>& terminate) noexcept {
    // Host code must not be able to throw its way past termination.
    try {
        log_report(report, options);
    } catch (...) {
        std::fputs("byeovd: logging failed\n", stderr);
    }
    if (options.action == Action::log) {
        return;
    }
    if (report.verdict != Verdict::no_findings && options.on_result) {
        try {
            options.on_result(report);
        } catch (...) {
            std::fputs("byeovd: result callback failed\n", stderr);
        }
    }
    const bool fatal = report.verdict == Verdict::detected ||
                       (report.verdict == Verdict::inconclusive &&
                        options.terminate_on_inconclusive);
    if (options.action == Action::terminate && fatal && terminate) {
        terminate();
    }
}

}  // namespace byeovd::detail
