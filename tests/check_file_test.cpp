#include <windows.h>

#include <array>
#include <byeovd/byeovd.hpp>
#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <string>

using byeovd::check_file;
using byeovd::DriverCategory;
using byeovd::HashKind;
using byeovd::KnownHash;
using byeovd::SignatureStatus;
using byeovd::Verdict;

namespace {

std::filesystem::path own_executable() {
    std::array<wchar_t, 1024> path{};
    GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    return path.data();
}

}

TEST_CASE("a checked file that matches an additional entry is detected") {
    const auto file = own_executable();
    const auto hashes = byeovd::hash_file(file);
    REQUIRE(hashes.sha256.known());
    const std::array entries{
        KnownHash{HashKind::file_sha256, byeovd::to_hex(*hashes.sha256.value()),
                  "our test binary", DriverCategory::vulnerable}};

    const auto checked = check_file(file, entries);

    REQUIRE(checked.known());
    const auto& report = *checked.value();
    CHECK(report.verdict == Verdict::detected);
    REQUIRE(report.database.known());
    REQUIRE(report.database.value()->has_value());
    CHECK((*report.database.value())->name == "our test binary");
}

TEST_CASE("an unsigned checked file is detected without a database match") {
    const auto checked = check_file(own_executable());

    REQUIRE(checked.known());
    const auto& report = *checked.value();
    CHECK(report.verdict == Verdict::detected);
    REQUIRE(report.signature.signature.known());
    CHECK(report.signature.signature.value()->status ==
          SignatureStatus::unsigned_file);
}

TEST_CASE("a file that cannot be opened is inconclusive") {
    const auto missing =
        std::filesystem::temp_directory_path() /
        (std::to_string(GetCurrentProcessId()) + "-missing.sys");

    const auto checked = check_file(missing);

    REQUIRE(checked.known());
    const auto& report = *checked.value();
    CHECK(report.verdict == Verdict::inconclusive);
    CHECK_FALSE(report.database.known());
    CHECK_FALSE(report.hashes.sha256.known());
    REQUIRE(report.file.known());
    CHECK(*report.file.value() == missing);
}
