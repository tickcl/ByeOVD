#include <windows.h>

#include <intrin.h>
#include <byeovd/byeovd.hpp>
#include <new>

#include "internal.hpp"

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

}

namespace detail {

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

[[noreturn]] void terminate_host() noexcept {
    TerminateProcess(GetCurrentProcess(), kTerminationExitCode);
    __fastfail(FAST_FAIL_FATAL_APP_EXIT);
}

}

namespace {

Checked<std::vector<DriverReport>> check_drivers(const ScanOptions& options) {
    const auto loaded = enumerate_drivers();
    if (!loaded.known()) {
        return *loaded.error();
    }
    std::vector<DriverReport> reports;
    reports.reserve(loaded.value()->size());
    for (const LoadedDriver& driver : *loaded.value()) {
        reports.push_back(detail::check_driver(driver, options));
    }
    return reports;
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

}

Checked<DriverReport> check_file(const std::filesystem::path& file,
                                 std::span<const KnownHash> additional,
                                 SignatureOptions signature) noexcept {
    try {
        ScanOptions options;
        options.additional.assign(additional.begin(), additional.end());
        options.signature = signature;
        return detail::check_driver({file.wstring(), file}, options);
    } catch (const std::bad_alloc&) {
        return CheckError{Stage::hashing, ERROR_NOT_ENOUGH_MEMORY};
    } catch (...) {
        return CheckError{Stage::hashing, ERROR_UNHANDLED_EXCEPTION};
    }
}

Report scan(const ScanOptions& options) noexcept {
    auto drivers = collect(options);
    const Verdict verdict = detail::judge_report(drivers);
    const Report report{std::move(drivers), query_system_state(), verdict};
    detail::apply_policy(report, options, detail::terminate_host);
    return report;
}

}
