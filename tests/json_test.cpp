#include <catch2/catch_test_macros.hpp>

#include "json.hpp"

using byeovd::cli::json_string;

TEST_CASE("JSON strings escape quotes, backslashes and control characters") {
    CHECK(json_string("a.sys") == R"("a.sys")");
    CHECK(json_string(R"(C:\x "y")") == R"("C:\\x \"y\"")");
    CHECK(json_string("a\nb\x01") == R"("a\u000ab\u0001")");
}
