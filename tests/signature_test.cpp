#include <windows.h>

#include <array>
#include <byeovd/byeovd.hpp>
#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <string>

#include "trust_result.hpp"

using byeovd::SignatureSource;
using byeovd::SignatureStatus;
using byeovd::Stage;
using byeovd::verify_signature;
using byeovd::detail::classify_revocation;
using byeovd::detail::classify_trust;
using byeovd::detail::TrustOutcome;

namespace {

std::filesystem::path system_file(const wchar_t* name) {
    std::array<wchar_t, MAX_PATH> directory{};
    GetSystemDirectoryW(directory.data(), MAX_PATH);
    return std::filesystem::path(directory.data()) / name;
}

std::filesystem::path own_executable() {
    std::array<wchar_t, 1024> path{};
    GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    return path.data();
}

}  // namespace

TEST_CASE("an embedded signature is trusted") {
    const auto check = verify_signature(system_file(L"ntoskrnl.exe"));

    REQUIRE(check.signature.known());
    CHECK(check.signature.value()->status == SignatureStatus::trusted);
    CHECK(check.signature.value()->source == SignatureSource::embedded);
}

TEST_CASE("a catalog signature is found") {
    const auto check = verify_signature(system_file(L"notepad.exe"));

    REQUIRE(check.signature.known());
    CHECK(check.signature.value()->status == SignatureStatus::trusted);
    CHECK(check.signature.value()->source == SignatureSource::catalog);
}

TEST_CASE("our own unsigned executable is reported as unsigned") {
    const auto check = verify_signature(own_executable());

    REQUIRE(check.signature.known());
    CHECK(check.signature.value()->status == SignatureStatus::unsigned_file);
    CHECK(check.signature.value()->source == SignatureSource::none);
    CHECK_FALSE(check.revoked.known());
}

TEST_CASE("a signed file that was modified is untrusted") {
    const auto copy = std::filesystem::temp_directory_path() /
                      (std::to_string(GetCurrentProcessId()) + "-tampered.exe");
    std::filesystem::copy_file(
        system_file(L"ntoskrnl.exe"), copy,
        std::filesystem::copy_options::overwrite_existing);
    {
        std::fstream file(copy,
                          std::ios::binary | std::ios::in | std::ios::out);
        file.seekg(0x2000);
        const char original = static_cast<char>(file.get());
        file.seekp(0x2000);
        file.put(static_cast<char>(original ^ 0xFF));
    }

    const auto check = verify_signature(copy);
    std::filesystem::remove(copy);

    REQUIRE(check.signature.known());
    CHECK(check.signature.value()->status == SignatureStatus::untrusted);
}

TEST_CASE("a missing file has an unknown signature") {
    const auto check = verify_signature(L"C:\\byeovd-no-such-file.sys");

    REQUIRE_FALSE(check.signature.known());
    CHECK(check.signature.error()->stage == Stage::signature);
    CHECK_FALSE(check.revoked.known());
}

TEST_CASE("trust results are classified") {
    CHECK(classify_trust(ERROR_SUCCESS, 0) == TrustOutcome::trusted);
    CHECK(classify_trust(TRUST_E_NOSIGNATURE,
                         static_cast<DWORD>(TRUST_E_NOSIGNATURE)) ==
          TrustOutcome::no_signature);
    CHECK(classify_trust(TRUST_E_NOSIGNATURE, ERROR_ACCESS_DENIED) ==
          TrustOutcome::failed);
    CHECK(classify_trust(TRUST_E_BAD_DIGEST, 0) == TrustOutcome::untrusted);
    CHECK(classify_trust(CERT_E_UNTRUSTEDROOT, 0) == TrustOutcome::untrusted);
    CHECK(classify_trust(CERT_E_REVOKED, 0) == TrustOutcome::revoked);
    CHECK(classify_trust(CRYPT_E_REVOKED, 0) == TrustOutcome::revoked);
    CHECK(classify_trust(E_FAIL, 0) == TrustOutcome::failed);
}

TEST_CASE("revocation is only negative when the whole chain was checked") {
    const auto ok = classify_revocation(ERROR_SUCCESS, CERT_TRUST_NO_ERROR);
    REQUIRE(ok.known());
    CHECK_FALSE(*ok.value());

    CHECK_FALSE(
        classify_revocation(ERROR_SUCCESS, CERT_TRUST_REVOCATION_STATUS_UNKNOWN)
            .known());
    CHECK_FALSE(
        classify_revocation(ERROR_SUCCESS, CERT_TRUST_IS_OFFLINE_REVOCATION)
            .known());
    CHECK_FALSE(classify_revocation(ERROR_SUCCESS, std::nullopt).known());
    CHECK_FALSE(
        classify_revocation(CRYPT_E_REVOCATION_OFFLINE, CERT_TRUST_NO_ERROR)
            .known());
}

TEST_CASE("a revoked certificate is reported from either source") {
    CHECK(*classify_revocation(CERT_E_REVOKED, std::nullopt).value());
    CHECK(*classify_revocation(ERROR_SUCCESS, CERT_TRUST_IS_REVOKED).value());
}
