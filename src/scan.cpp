#include <windows.h>

#include <intrin.h>
#include <byeovd/byeovd.hpp>
#include <new>

#include "checks.hpp"
#include "file_handle.hpp"
#include "policy.hpp"

namespace byeovd {
namespace {

DriverReport not_checked(const LoadedDriver& driver, const CheckError& error) {
    return {driver.reported_path,
            driver.file,
            detail::unknown_hashes(error),
            error,
            detail::unknown_signature(error),
            Verdict::inconclusive};
}

DriverReport check_driver(const LoadedDriver& driver,
                          const ScanOptions& options) {
    if (!driver.file.known()) {
        return not_checked(driver, *driver.file.error());
    }
    const std::filesystem::path& path = *driver.file.value();
    const detail::UniqueFile handle = detail::open_for_inspection(path);
    if (!handle) {
        return not_checked(driver, CheckError{Stage::hashing, GetLastError()});
    }
    const FileHashes hashes = detail::hash_open_file(handle.get());
    DriverReport report{
        driver.reported_path,
        driver.file,
        hashes,
        match_database(hashes, options.additional),
        detail::verify_open_file(path, handle.get(), options.signature),
        Verdict::inconclusive};
    report.verdict = detail::judge_driver(report);
    return report;
}

Checked<std::vector<DriverReport>> check_drivers(const ScanOptions& options) {
    const auto loaded = enumerate_drivers();
    if (!loaded.known()) {
        return *loaded.error();
    }
    std::vector<DriverReport> reports;
    reports.reserve(loaded.value()->size());
    for (const LoadedDriver& driver : *loaded.value()) {
        reports.push_back(check_driver(driver, options));
    }
    return reports;
}

[[noreturn]] void terminate_host() noexcept {
    TerminateProcess(GetCurrentProcess(), kTerminationExitCode);
    // Reached only if termination was refused.
    __fastfail(FAST_FAIL_FATAL_APP_EXIT);
}

Checked<std::vector<DriverReport>> collect(
    const ScanOptions& options) noexcept {
    try {
        return check_drivers(options);
    } catch (const std::bad_alloc&) {
        return CheckError{Stage::enumeration, ERROR_NOT_ENOUGH_MEMORY};
    } catch (...) {
        return CheckError{Stage::enumeration, ERROR_UNHANDLED_EXCEPTION};
    }
}

}  // namespace

Report scan(const ScanOptions& options) noexcept {
    auto drivers = collect(options);
    const Verdict verdict = detail::judge_report(drivers);
    const Report report{std::move(drivers), query_system_state(), verdict};
    detail::apply_policy(report, options, terminate_host);
    return report;
}

}  // namespace byeovd
