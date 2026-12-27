#include <windows.h>

#include <byeovd/byeovd.hpp>
#include <iostream>
#include <string>

namespace {

std::string to_utf8(const std::filesystem::path& path) {
    const std::u8string text = path.u8string();
    return {text.begin(), text.end()};
}

template <class Digest>
void print_hash(const char* label, const byeovd::Checked<Digest>& hash) {
    std::cout << "  " << label << ' ';
    if (hash.known()) {
        std::cout << byeovd::to_hex(*hash.value());
    } else {
        std::cout << "unknown (error " << hash.error()->win32_code << ')';
    }
    std::cout << '\n';
}

void print_match(
    const byeovd::Checked<std::optional<byeovd::DatabaseMatch>>& result) {
    std::cout << "  database            ";
    if (!result.known()) {
        std::cout << "unknown (error " << result.error()->win32_code << ")\n";
    } else if (!result.value()->has_value()) {
        std::cout << "not listed\n";
    } else {
        const byeovd::DatabaseMatch& match = **result.value();
        std::cout << (match.category == byeovd::DriverCategory::malicious
                          ? "MALICIOUS "
                          : "VULNERABLE ")
                  << match.name << ' ' << match.id
                  << (match.verified ? "" : " (unverified record)") << '\n';
    }
}

void print_signature(const byeovd::SignatureCheck& check) {
    std::cout << "  signature           ";
    if (!check.signature.known()) {
        std::cout << "unknown (error " << check.signature.error()->win32_code
                  << ")\n";
        return;
    }
    const byeovd::Signature& signature = *check.signature.value();
    switch (signature.status) {
        case byeovd::SignatureStatus::trusted:
            std::cout << "trusted";
            break;
        case byeovd::SignatureStatus::unsigned_file:
            std::cout << "UNSIGNED\n";
            return;
        case byeovd::SignatureStatus::untrusted:
            std::cout << "UNTRUSTED";
            break;
    }
    std::cout << (signature.source == byeovd::SignatureSource::catalog
                      ? " (catalog)"
                      : " (embedded)")
              << ", revoked: ";
    if (!check.revoked.known()) {
        std::cout << "unknown\n";
    } else {
        std::cout << (*check.revoked.value() ? "YES" : "no") << '\n';
    }
}

void print_file(const std::filesystem::path& file) {
    std::cout << to_utf8(file) << '\n';
    const byeovd::FileHashes hashes = byeovd::hash_file(file);
    print_hash("sha256             ", hashes.sha256);
    print_hash("authentihash-sha256", hashes.authentihash_sha256);
    print_hash("authentihash-sha1  ", hashes.authentihash_sha1);
    print_hash("sha1               ", hashes.sha1);
    print_match(byeovd::match_database(hashes));
    print_signature(byeovd::verify_signature(file));
}

void print_flag(const char* label, const byeovd::Checked<bool>& flag) {
    std::cout << label;
    if (!flag.known()) {
        std::cout << "unknown (error " << flag.error()->win32_code << ")\n";
    } else {
        std::cout << (*flag.value() ? "on" : "off") << '\n';
    }
}

const char* describe(byeovd::BlocklistState state) {
    switch (state) {
        case byeovd::BlocklistState::enforced_by_hvci:
            return "enforced (HVCI)";
        case byeovd::BlocklistState::enabled_in_registry:
            return "enabled in registry";
        case byeovd::BlocklistState::disabled_in_registry:
            return "disabled in registry";
    }
    return "unknown";
}

void print_system_state() {
    const byeovd::SystemState state = byeovd::query_system_state();
    print_flag("signature enforcement: ", state.signature_enforcement);
    print_flag("test signing:          ", state.test_signing);
    print_flag("HVCI:                  ", state.hvci);
    std::cout << "driver blocklist:      ";
    if (state.blocklist.known()) {
        std::cout << describe(*state.blocklist.value()) << '\n';
    } else {
        std::cout << "unknown (error " << state.blocklist.error()->win32_code
                  << ")\n";
    }
}

}  // namespace

// Without arguments lists the loaded drivers. With arguments hashes the files.
int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    std::cout << "ByeOVD " << byeovd::version() << '\n';

    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            print_file(argv[i]);
        }
        return 0;
    }

    print_system_state();
    const auto drivers = byeovd::enumerate_drivers();
    if (!drivers.known()) {
        std::cerr << "driver list: unknown (error "
                  << drivers.error()->win32_code << ")\n";
        return 2;
    }

    std::size_t unresolved = 0;
    for (const byeovd::LoadedDriver& driver : *drivers.value()) {
        if (!driver.file.known()) {
            ++unresolved;
            std::cout << "unknown (error " << driver.file.error()->win32_code
                      << "): " << to_utf8(driver.reported_path) << '\n';
            continue;
        }
        print_file(*driver.file.value());
    }
    std::cout << drivers.value()->size() << " loaded, " << unresolved
              << " without a file\n";
    return 0;
}
