#include <windows.h>

#include <byeovd/byeovd.hpp>

#include "nt_query.hpp"
#include "state_rules.hpp"

namespace byeovd {
namespace detail {
namespace {

constexpr std::uint32_t kEnabled = 0x0001;
constexpr std::uint32_t kTestSign = 0x0002;
constexpr std::uint32_t kHvciEnabled = 0x0400;
constexpr std::uint32_t kHvciAuditMode = 0x0800;

Checked<BlocklistState> blocklist_state(
    const Checked<bool>& hvci, const Checked<std::uint32_t>& value) noexcept {
    if (hvci.known() && *hvci.value()) {
        return BlocklistState::enforced_by_hvci;
    }
    if (!value.known()) {
        // No value does not say which default applies, so do not guess.
        return *value.error();
    }
    switch (*value.value()) {
        case 0:
            return BlocklistState::disabled_in_registry;
        case 1:
            return BlocklistState::enabled_in_registry;
        default:
            return CheckError{Stage::system_state, ERROR_INVALID_DATA};
    }
}

}  // namespace

SystemState interpret_system_state(
    const Checked<std::uint32_t>& options,
    const Checked<std::uint32_t>& blocklist_value) noexcept {
    const auto flag = [&options](std::uint32_t set,
                                 std::uint32_t clear) -> Checked<bool> {
        if (!options.known()) {
            return *options.error();
        }
        return (*options.value() & set) != 0 && (*options.value() & clear) == 0;
    };
    const Checked<bool> hvci = flag(kHvciEnabled, kHvciAuditMode);
    return {flag(kEnabled, 0), flag(kTestSign, 0), hvci,
            blocklist_state(hvci, blocklist_value)};
}

}  // namespace detail

namespace {

constexpr int kSystemCodeIntegrityInformation = 103;

Checked<std::uint32_t> code_integrity_options() noexcept {
    struct {
        ULONG length;
        ULONG options;
    } information{sizeof(information), 0};

    const detail::NtResult result = detail::query_system_information(
        kSystemCodeIntegrityInformation, &information, sizeof(information));
    if (result.error != ERROR_SUCCESS) {
        return CheckError{Stage::system_state, result.error};
    }
    if (result.length != sizeof(information)) {
        return CheckError{Stage::system_state, ERROR_INVALID_DATA};
    }
    return static_cast<std::uint32_t>(information.options);
}

Checked<std::uint32_t> blocklist_registry_value() noexcept {
    DWORD value = 0;
    DWORD size = sizeof(value);
    const LSTATUS status = RegGetValueW(
        HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
        L"VulnerableDriverBlocklistEnable", RRF_RT_REG_DWORD, nullptr, &value,
        &size);
    if (status != ERROR_SUCCESS) {
        return CheckError{Stage::system_state,
                          static_cast<std::uint32_t>(status)};
    }
    return static_cast<std::uint32_t>(value);
}

}  // namespace

SystemState query_system_state() noexcept {
    return detail::interpret_system_state(code_integrity_options(),
                                          blocklist_registry_value());
}

}  // namespace byeovd
