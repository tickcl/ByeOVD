#include <byeovd/byeovd.hpp>
#include <catch2/catch_test_macros.hpp>
#include <cstdint>

#include "state_rules.hpp"

using byeovd::BlocklistState;
using byeovd::Checked;
using byeovd::CheckError;
using byeovd::Stage;
using byeovd::detail::interpret_system_state;

namespace {

const Checked<std::uint32_t> kNoValue{CheckError{Stage::system_state, 2}};

}  // namespace

TEST_CASE("code integrity flags are read separately") {
    const auto state = interpret_system_state(0x01u, kNoValue);

    CHECK(*state.signature_enforcement.value());
    CHECK_FALSE(*state.test_signing.value());
    CHECK_FALSE(*state.hvci.value());
}

TEST_CASE("test signing and disabled enforcement are reported") {
    const auto state = interpret_system_state(0x02u, kNoValue);

    CHECK_FALSE(*state.signature_enforcement.value());
    CHECK(*state.test_signing.value());
}

TEST_CASE("HVCI in audit mode does not count as enforced") {
    CHECK(*interpret_system_state(0x401u, kNoValue).hvci.value());
    CHECK_FALSE(*interpret_system_state(0xC01u, kNoValue).hvci.value());
}

TEST_CASE("HVCI enforces the blocklist whatever the registry says") {
    const auto state = interpret_system_state(0x401u, 0u);

    CHECK(*state.blocklist.value() == BlocklistState::enforced_by_hvci);
}

TEST_CASE("without HVCI the blocklist state comes from the registry") {
    CHECK(*interpret_system_state(0x01u, 1u).blocklist.value() ==
          BlocklistState::enabled_in_registry);
    CHECK(*interpret_system_state(0x01u, 0u).blocklist.value() ==
          BlocklistState::disabled_in_registry);
}

TEST_CASE("a missing or unexpected blocklist value is unknown") {
    CHECK_FALSE(interpret_system_state(0x01u, kNoValue).blocklist.known());
    CHECK_FALSE(interpret_system_state(0x01u, 7u).blocklist.known());
}

TEST_CASE("failed code integrity query leaves its answers unknown") {
    const Checked<std::uint32_t> failed{CheckError{Stage::system_state, 5}};

    const auto state = interpret_system_state(failed, 1u);

    CHECK_FALSE(state.signature_enforcement.known());
    CHECK_FALSE(state.test_signing.known());
    CHECK_FALSE(state.hvci.known());
    CHECK(*state.blocklist.value() == BlocklistState::enabled_in_registry);
}

TEST_CASE("the live code integrity query needs no elevation") {
    const auto state = byeovd::query_system_state();

    CHECK(state.signature_enforcement.known());
    CHECK(state.test_signing.known());
    CHECK(state.hvci.known());
}
