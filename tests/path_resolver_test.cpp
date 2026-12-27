#include "path_resolver.hpp"

#include <catch2/catch_test_macros.hpp>
#include <string_view>

using byeovd::detail::resolve_kernel_path;
using byeovd::detail::SystemPaths;

namespace {

const SystemPaths kSystem{
    L"C:\\Windows",
    {{L"\\Device\\HarddiskVolume1", L"E:"},
     {L"\\Device\\HarddiskVolume10", L"D:"}},
};

std::wstring resolved(std::wstring_view reported) {
    const auto result = resolve_kernel_path(reported, kSystem);
    REQUIRE(result.known());
    return result.value()->wstring();
}

bool rejected(std::wstring_view reported) {
    const auto result = resolve_kernel_path(reported, kSystem);
    return !result.known() &&
           result.error()->stage == byeovd::Stage::path_resolution;
}

}  // namespace

TEST_CASE("SystemRoot prefix maps to the Windows directory") {
    CHECK(resolved(LR"(\SystemRoot\System32\drivers\a.sys)") ==
          LR"(C:\Windows\System32\drivers\a.sys)");
    CHECK(resolved(LR"(\systemroot\system32\a.sys)") ==
          LR"(C:\Windows\system32\a.sys)");
}

TEST_CASE("NT object prefix is removed from drive paths") {
    CHECK(resolved(LR"(\??\D:\tools\a.sys)") == LR"(D:\tools\a.sys)");
}

TEST_CASE("a drive path is kept") {
    CHECK(resolved(LR"(C:\x\a.sys)") == LR"(C:\x\a.sys)");
}

TEST_CASE("a system32 relative path is under the Windows directory") {
    CHECK(resolved(LR"(System32\drivers\a.sys)") ==
          LR"(C:\Windows\System32\drivers\a.sys)");
}

TEST_CASE("a rooted path without a drive is on the system drive") {
    CHECK(resolved(LR"(\Windows\a.sys)") == LR"(C:\Windows\a.sys)");
}

TEST_CASE("a device path is mapped by whole volume name") {
    CHECK(resolved(LR"(\Device\HarddiskVolume10\a.sys)") == LR"(D:\a.sys)");
    CHECK(resolved(LR"(\Device\HarddiskVolume1\a.sys)") == LR"(E:\a.sys)");
}

TEST_CASE("forms that cannot be resolved safely are rejected") {
    CHECK(rejected(L""));
    CHECK(rejected(L"dump_diskdump.sys"));
    CHECK(rejected(LR"(\Device\HarddiskVolume2\a.sys)"));
    CHECK(rejected(LR"(\Device\Mup\server\share\a.sys)"));
    CHECK(rejected(LR"(\??\UNC\server\share\a.sys)"));
    CHECK(rejected(LR"(\\server\share\a.sys)"));
    CHECK(rejected(LR"(\SystemRoot\)"));
}
