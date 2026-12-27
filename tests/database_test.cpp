#include <algorithm>
#include <array>
#include <byeovd/byeovd.hpp>
#include <catch2/catch_test_macros.hpp>
#include <string>
#include <vector>

#include "database.hpp"

using byeovd::CheckError;
using byeovd::DriverCategory;
using byeovd::FileHashes;
using byeovd::HashKind;
using byeovd::KnownHash;
using byeovd::Sha1Digest;
using byeovd::Sha256Digest;
using byeovd::Stage;
using byeovd::detail::Database;
using byeovd::detail::HashEntry;
using byeovd::detail::match_hashes;
using byeovd::detail::Record;

namespace {

constexpr Sha256Digest digest32(std::uint8_t fill) {
    Sha256Digest digest{};
    digest.fill(fill);
    return digest;
}

constexpr Sha1Digest digest20(std::uint8_t fill) {
    Sha1Digest digest{};
    digest.fill(fill);
    return digest;
}

constexpr std::array<Record, 2> kRecords{{
    {"id-bad", "bad.sys", DriverCategory::malicious, true},
    {"id-weak", "weak.sys", DriverCategory::vulnerable, false},
}};
constexpr std::array<HashEntry<32>, 2> kFile{
    {{digest32(0x10), 0}, {digest32(0x20), 1}}};
constexpr std::array<HashEntry<32>, 1> kAuth256{{{digest32(0x30), 1}}};
constexpr std::array<HashEntry<20>, 1> kAuth1{{{digest20(0x40), 0}}};
constexpr std::array<HashEntry<20>, 1> kSha1{{{digest20(0x50), 1}}};
const Database kDatabase{kRecords, kFile, kAuth256, kAuth1, kSha1};

// Hashes that are in no table.
FileHashes unlisted() {
    return {digest32(1), digest32(2), digest20(3), digest20(4)};
}

}  // namespace

TEST_CASE("each kind of hash finds its record") {
    const auto find = [](const FileHashes& hashes) {
        const auto result = match_hashes(kDatabase, hashes, {});
        REQUIRE(result.known());
        REQUIRE(result.value()->has_value());
        return **result.value();
    };
    FileHashes by_file = unlisted();
    by_file.sha256 = digest32(0x20);
    FileHashes by_auth256 = unlisted();
    by_auth256.authentihash_sha256 = digest32(0x30);
    FileHashes by_auth1 = unlisted();
    by_auth1.authentihash_sha1 = digest20(0x40);
    FileHashes by_sha1 = unlisted();
    by_sha1.sha1 = digest20(0x50);

    CHECK(find(by_file).name == "weak.sys");
    CHECK_FALSE(find(by_file).verified);
    CHECK(find(by_file).matched_by == HashKind::file_sha256);
    CHECK(find(by_auth256).matched_by == HashKind::authentihash_sha256);
    CHECK(find(by_auth1).category == DriverCategory::malicious);
    CHECK(find(by_auth1).matched_by == HashKind::authentihash_sha1);
    CHECK(find(by_sha1).matched_by == HashKind::file_sha1);
}

TEST_CASE("unlisted hashes are not a match") {
    const auto result = match_hashes(kDatabase, unlisted(), {});

    REQUIRE(result.known());
    CHECK_FALSE(result.value()->has_value());
}

TEST_CASE("a missing hash makes a negative answer unknown") {
    FileHashes hashes = unlisted();
    hashes.authentihash_sha256 = CheckError{Stage::hashing, 5};

    const auto result = match_hashes(kDatabase, hashes, {});

    REQUIRE_FALSE(result.known());
    CHECK(result.error()->win32_code == 5);
}

TEST_CASE("a match stands even if another hash is missing") {
    FileHashes hashes = unlisted();
    hashes.sha256 = digest32(0x10);
    hashes.authentihash_sha256 = CheckError{Stage::hashing, 5};

    const auto result = match_hashes(kDatabase, hashes, {});

    REQUIRE(result.known());
    CHECK(result.value()->has_value());
}

TEST_CASE("an integrator entry matches regardless of hex case") {
    const std::vector<KnownHash> extra{{HashKind::file_sha256,
                                        std::string(64, 'A'), "test.sys",
                                        DriverCategory::vulnerable}};
    FileHashes hashes = unlisted();
    hashes.sha256 = digest32(0xAA);

    const auto result = match_hashes(kDatabase, hashes, extra);

    REQUIRE(result.known());
    REQUIRE(result.value()->has_value());
    CHECK((*result.value())->name == "test.sys");
}

TEST_CASE("a malformed integrator entry is an error, not ignored") {
    const std::vector<KnownHash> extra{{HashKind::file_sha256, "abcd",
                                        "test.sys",
                                        DriverCategory::vulnerable}};

    const auto result = match_hashes(kDatabase, unlisted(), extra);

    REQUIRE_FALSE(result.known());
    CHECK(result.error()->stage == Stage::database);
}

TEST_CASE("our own harmless file is found through a test entry") {
    const auto hashes = byeovd::hash_file("C:\\Windows\\System32\\cmd.exe");
    REQUIRE(hashes.authentihash_sha256.known());
    const std::vector<KnownHash> extra{
        {HashKind::authentihash_sha256,
         byeovd::to_hex(*hashes.authentihash_sha256.value()), "test-entry",
         DriverCategory::vulnerable}};

    const auto with_entry = byeovd::match_database(hashes, extra);
    const auto without_entry = byeovd::match_database(hashes);

    REQUIRE(with_entry.known());
    CHECK(with_entry.value()->has_value());
    REQUIRE(without_entry.known());
    CHECK_FALSE(without_entry.value()->has_value());
}

TEST_CASE("the embedded database is populated and sorted") {
    const Database& database = byeovd::detail::embedded_database();
    const auto check = [&database](const auto& table) {
        CHECK(table.size() > 1000);
        CHECK(std::ranges::is_sorted(table, {},
                                     [](const auto& e) { return e.hash; }));
        CHECK(std::ranges::all_of(table, [&database](const auto& e) {
            return e.record < database.records.size();
        }));
    };

    check(database.file_sha256);
    check(database.authentihash_sha256);
    check(database.authentihash_sha1);
    check(database.file_sha1);
}
