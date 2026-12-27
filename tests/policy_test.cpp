#include <windows.h>

#include <array>
#include <byeovd/byeovd.hpp>
#include <catch2/catch_test_macros.hpp>
#include <stdexcept>
#include <string>
#include <vector>

#include "policy.hpp"

using byeovd::Action;
using byeovd::CheckError;
using byeovd::DatabaseMatch;
using byeovd::DriverCategory;
using byeovd::DriverReport;
using byeovd::HashKind;
using byeovd::Report;
using byeovd::ScanOptions;
using byeovd::Signature;
using byeovd::SignatureSource;
using byeovd::SignatureStatus;
using byeovd::Stage;
using byeovd::Verdict;
using byeovd::detail::apply_policy;
using byeovd::detail::judge_driver;
using byeovd::detail::judge_report;

namespace {

const CheckError kFailed{Stage::signature, 5};

DriverReport healthy() {
    return {
        L"\\SystemRoot\\a.sys",
        std::filesystem::path{L"C:\\a.sys"},
        {byeovd::Sha256Digest{}, byeovd::Sha256Digest{}, byeovd::Sha1Digest{},
         byeovd::Sha1Digest{}},
        std::optional<DatabaseMatch>{},
        {Signature{SignatureStatus::trusted, SignatureSource::embedded}, false},
        Verdict::no_findings};
}

DriverReport listed() {
    DriverReport driver = healthy();
    driver.database = std::optional<DatabaseMatch>{
        DatabaseMatch{"id", "bad.sys", DriverCategory::vulnerable, true,
                      HashKind::file_sha256}};
    return driver;
}

Report report_with(Verdict verdict) {
    DriverReport driver = verdict == Verdict::detected ? listed() : healthy();
    driver.verdict = verdict;
    const CheckError error{Stage::system_state, 1};
    return {std::vector<DriverReport>{driver},
            {error, error, error, error},
            verdict};
}

struct Run {
    int logged = 0;
    int called = 0;
    int terminated = 0;
};

Run run(Verdict verdict, Action action, bool on_inconclusive = false) {
    Run result;
    ScanOptions options;
    options.action = action;
    options.terminate_on_inconclusive = on_inconclusive;
    options.log = [&result](std::string_view) { ++result.logged; };
    options.on_result = [&result](const Report&) { ++result.called; };
    apply_policy(report_with(verdict), options,
                 [&result] { ++result.terminated; });
    return result;
}

}  // namespace

TEST_CASE("a driver with every check passed has no findings") {
    CHECK(judge_driver(healthy()) == Verdict::no_findings);
}

TEST_CASE("a listed, unsigned, untrusted or revoked driver is detected") {
    CHECK(judge_driver(listed()) == Verdict::detected);

    for (const auto status :
         {SignatureStatus::unsigned_file, SignatureStatus::untrusted}) {
        DriverReport driver = healthy();
        driver.signature.signature = Signature{status, SignatureSource::none};
        CHECK(judge_driver(driver) == Verdict::detected);
    }

    DriverReport revoked = healthy();
    revoked.signature.revoked = true;
    CHECK(judge_driver(revoked) == Verdict::detected);
}

TEST_CASE("any check that did not run makes a driver inconclusive") {
    DriverReport no_file = healthy();
    no_file.file = kFailed;
    DriverReport no_database = healthy();
    no_database.database = kFailed;
    DriverReport no_signature = healthy();
    no_signature.signature.signature = kFailed;
    DriverReport no_revocation = healthy();
    no_revocation.signature.revoked = kFailed;

    CHECK(judge_driver(no_file) == Verdict::inconclusive);
    CHECK(judge_driver(no_database) == Verdict::inconclusive);
    CHECK(judge_driver(no_signature) == Verdict::inconclusive);
    CHECK(judge_driver(no_revocation) == Verdict::inconclusive);
}

TEST_CASE("a detection stands even if another check failed") {
    DriverReport driver = listed();
    driver.signature.signature = kFailed;

    CHECK(judge_driver(driver) == Verdict::detected);
}

TEST_CASE("the report verdict is the strongest driver verdict") {
    DriverReport inconclusive = healthy();
    inconclusive.verdict = Verdict::inconclusive;
    DriverReport detected = healthy();
    detected.verdict = Verdict::detected;
    using Drivers = std::vector<DriverReport>;

    CHECK(judge_report(Drivers{healthy()}) == Verdict::no_findings);
    CHECK(judge_report(Drivers{healthy(), inconclusive}) ==
          Verdict::inconclusive);
    CHECK(judge_report(Drivers{inconclusive, detected, healthy()}) ==
          Verdict::detected);
    CHECK(judge_report(CheckError{Stage::enumeration, 5}) ==
          Verdict::inconclusive);
    CHECK(judge_report(Drivers{}) == Verdict::inconclusive);
}

TEST_CASE("the default action only logs") {
    const Run result = run(Verdict::detected, ScanOptions{}.action);

    CHECK(result.logged > 0);
    CHECK(result.called == 0);
    CHECK(result.terminated == 0);
}

TEST_CASE("the callback action reports anything short of no findings") {
    CHECK(run(Verdict::detected, Action::callback).called == 1);
    CHECK(run(Verdict::inconclusive, Action::callback).called == 1);
    CHECK(run(Verdict::no_findings, Action::callback).called == 0);
}

TEST_CASE("termination needs a detection unless the host asks for more") {
    CHECK(run(Verdict::detected, Action::terminate).terminated == 1);
    CHECK(run(Verdict::inconclusive, Action::terminate).terminated == 0);
    CHECK(run(Verdict::inconclusive, Action::terminate, true).terminated == 1);
    CHECK(run(Verdict::no_findings, Action::terminate, true).terminated == 0);
}

TEST_CASE("a throwing host callback does not stop termination") {
    ScanOptions options;
    options.action = Action::terminate;
    options.log = [](std::string_view) { throw std::runtime_error("log"); };
    options.on_result = [](const Report&) { throw std::runtime_error("cb"); };
    int terminated = 0;

    apply_policy(report_with(Verdict::detected), options,
                 [&terminated] { ++terminated; });

    CHECK(terminated == 1);
}

// Run only as a child of the next test, because it ends the process.
TEST_CASE("terminate child", "[.terminate-child]") {
    std::array<wchar_t, MAX_PATH> directory{};
    GetSystemDirectoryW(directory.data(), MAX_PATH);
    const auto hashes = byeovd::hash_file(
        std::filesystem::path(directory.data()) / L"ntoskrnl.exe");
    REQUIRE(hashes.sha256.known());

    ScanOptions options;
    options.action = Action::terminate;
    options.log = [](std::string_view) {};
    options.additional = {{HashKind::file_sha256,
                           byeovd::to_hex(*hashes.sha256.value()), "test",
                           DriverCategory::vulnerable}};
    static_cast<void>(byeovd::scan(options));
    FAIL("the process should have been terminated");
}

TEST_CASE("a detection with the terminate action ends the process") {
    std::array<wchar_t, 1024> self{};
    GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size()));
    std::wstring command =
        L"\"" + std::wstring(self.data()) + L"\" \"terminate child\"";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    REQUIRE(CreateProcessW(self.data(), command.data(), nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                           &process));
    const DWORD waited = WaitForSingleObject(process.hProcess, 120000);
    DWORD exit_code = 0;
    GetExitCodeProcess(process.hProcess, &exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);

    CHECK(waited == WAIT_OBJECT_0);
    CHECK(exit_code == byeovd::kTerminationExitCode);
}
