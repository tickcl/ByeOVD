// Runs against the real machine. Needs no elevation.
#include <algorithm>
#include <byeovd/byeovd.hpp>
#include <catch2/catch_test_macros.hpp>
#include <filesystem>

TEST_CASE("the running kernel is enumerated and resolves to a file") {
    const auto drivers = byeovd::enumerate_drivers();

    REQUIRE(drivers.known());
    const auto kernel = std::ranges::find_if(
        *drivers.value(), [](const byeovd::LoadedDriver& driver) {
            return driver.reported_path.ends_with(L"ntoskrnl.exe");
        });
    REQUIRE(kernel != drivers.value()->end());
    REQUIRE(kernel->file.known());
    CHECK(std::filesystem::is_regular_file(*kernel->file.value()));
}
