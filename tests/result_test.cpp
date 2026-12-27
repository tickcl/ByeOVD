#include <byeovd/byeovd.hpp>
#include <catch2/catch_test_macros.hpp>

TEST_CASE("a successful check holds its value and no error") {
    const byeovd::Checked<bool> result{false};

    REQUIRE(result.known());
    REQUIRE(result.value() != nullptr);
    CHECK_FALSE(*result.value());
    CHECK(result.error() == nullptr);
}

TEST_CASE("a failed check is unknown and exposes no value") {
    const byeovd::Checked<bool> result{
        byeovd::CheckError{byeovd::Stage::hashing, 5}};

    CHECK_FALSE(result.known());
    CHECK(result.value() == nullptr);
    REQUIRE(result.error() != nullptr);
    CHECK(result.error()->stage == byeovd::Stage::hashing);
    CHECK(result.error()->win32_code == 5);
}
