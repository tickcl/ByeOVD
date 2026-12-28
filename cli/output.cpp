#include "output.hpp"

#include <string>

#include "json.hpp"

namespace byeovd::cli {
namespace {

std::string utf8(const std::filesystem::path& path) {
    const std::u8string text = path.u8string();
    return {text.begin(), text.end()};
}

const char* name_of(Verdict verdict) {
    switch (verdict) {
        case Verdict::detected:
            return "detected";
        case Verdict::no_findings:
            return "no_findings";
        case Verdict::inconclusive:
            break;
    }
    return "inconclusive";
}

std::string flag(const Checked<bool>& value, const char* yes, const char* no) {
    if (!value.known()) {
        return "unknown";
    }
    return *value.value() ? yes : no;
}

std::string blocklist(const Checked<BlocklistState>& state) {
    if (state.known()) {
        switch (*state.value()) {
            case BlocklistState::enforced_by_hvci:
                return "enforced_by_hvci";
            case BlocklistState::enabled_in_registry:
                return "enabled_in_registry";
            case BlocklistState::disabled_in_registry:
                return "disabled_in_registry";
        }
    }
    return "unknown";
}

template <class Digest>
std::string digest(const Checked<Digest>& hash) {
    return hash.known() ? to_hex(*hash.value()) : "unknown";
}

std::string database(const Checked<std::optional<DatabaseMatch>>& result) {
    if (!result.known()) {
        return "unknown";
    }
    if (!result.value()->has_value()) {
        return "not_listed";
    }
    const DatabaseMatch& match = **result.value();
    std::string text = match.category == DriverCategory::malicious
                           ? "malicious"
                           : "vulnerable";
    text += " " + match.name + " " + match.id;
    return match.verified ? text : text + " (unverified record)";
}

std::string signature(const Checked<Signature>& result) {
    if (!result.known()) {
        return "unknown";
    }
    const Signature& value = *result.value();
    const std::string source =
        value.source == SignatureSource::catalog ? "catalog" : "embedded";
    switch (value.status) {
        case SignatureStatus::trusted:
            return "trusted (" + source + ")";
        case SignatureStatus::unsigned_file:
            return "unsigned";
        case SignatureStatus::untrusted:
            break;
    }
    return "untrusted (" + source + ")";
}

void print_checks(std::ostream& out, const FileHashes& hashes,
                  const Checked<std::optional<DatabaseMatch>>& match,
                  const SignatureCheck& check) {
    out << "  sha256              " << digest(hashes.sha256) << '\n'
        << "  authentihash-sha256 " << digest(hashes.authentihash_sha256)
        << '\n'
        << "  authentihash-sha1   " << digest(hashes.authentihash_sha1) << '\n'
        << "  sha1                " << digest(hashes.sha1) << '\n'
        << "  database            " << database(match) << '\n'
        << "  signature           " << signature(check.signature) << '\n'
        << "  revoked             " << flag(check.revoked, "yes", "no") << '\n';
}

void member(std::ostream& out, const char* key, const std::string& value) {
    out << json_string(key) << ':' << json_string(value) << ',';
}

void print_driver(std::ostream& out, const DriverReport& driver) {
    out << '{';
    member(out, "reported_path", utf8(driver.reported_path));
    member(out, "file",
           driver.file.known() ? utf8(*driver.file.value()) : "unknown");
    member(out, "sha256", digest(driver.hashes.sha256));
    member(out, "authentihash_sha256",
           digest(driver.hashes.authentihash_sha256));
    member(out, "authentihash_sha1", digest(driver.hashes.authentihash_sha1));
    member(out, "sha1", digest(driver.hashes.sha1));
    member(out, "database", database(driver.database));
    member(out, "signature", signature(driver.signature.signature));
    member(out, "revoked", flag(driver.signature.revoked, "yes", "no"));
    out << "\"verdict\":" << json_string(name_of(driver.verdict)) << '}';
}

void print_drivers(std::ostream& out, std::span<const DriverReport> drivers) {
    out << '[';
    const char* separator = "";
    for (const DriverReport& driver : drivers) {
        out << separator;
        print_driver(out, driver);
        separator = ",";
    }
    out << ']';
}

}

void print_text(std::ostream& out, const Report& report, bool all) {
    const SystemState& state = report.system_state;
    out << "signature enforcement: "
        << flag(state.signature_enforcement, "on", "off") << '\n'
        << "test signing:          " << flag(state.test_signing, "on", "off")
        << '\n'
        << "HVCI:                  " << flag(state.hvci, "on", "off") << '\n'
        << "driver blocklist:      " << blocklist(state.blocklist) << '\n';

    if (!report.drivers.known()) {
        out << "driver list: unknown (error "
            << report.drivers.error()->win32_code << ")\n";
    } else {
        std::size_t detected = 0;
        std::size_t inconclusive = 0;
        for (const DriverReport& driver : *report.drivers.value()) {
            detected += driver.verdict == Verdict::detected;
            inconclusive += driver.verdict == Verdict::inconclusive;
            if (!all && driver.verdict == Verdict::no_findings) {
                continue;
            }
            out << '\n'
                << name_of(driver.verdict) << ": "
                << utf8(driver.file.known()
                            ? *driver.file.value()
                            : std::filesystem::path{driver.reported_path})
                << '\n';
            if (driver.file.known()) {
                print_checks(out, driver.hashes, driver.database,
                             driver.signature);
            } else {
                out << "  file                unknown (error "
                    << driver.file.error()->win32_code << ")\n";
            }
        }
        out << '\n'
            << report.drivers.value()->size() << " drivers, " << detected
            << " detected, " << inconclusive << " inconclusive\n";
    }
    out << "result: " << name_of(report.verdict) << '\n';
}

void print_json(std::ostream& out, const Report& report) {
    const SystemState& state = report.system_state;
    out << '{';
    member(out, "version", std::string{version()});
    member(out, "verdict", name_of(report.verdict));
    out << "\"system_state\":{";
    member(out, "signature_enforcement",
           flag(state.signature_enforcement, "on", "off"));
    member(out, "test_signing", flag(state.test_signing, "on", "off"));
    member(out, "hvci", flag(state.hvci, "on", "off"));
    out << "\"driver_blocklist\":" << json_string(blocklist(state.blocklist))
        << "},\"drivers\":";
    if (!report.drivers.known()) {
        out << "\"unknown\"";
    } else {
        print_drivers(out, *report.drivers.value());
    }
    out << "}\n";
}

void print_file(std::ostream& out, const DriverReport& report) {
    out << utf8(report.reported_path) << '\n';
    print_checks(out, report.hashes, report.database, report.signature);
}

void print_files_json(std::ostream& out, std::span<const DriverReport> files,
                      Verdict verdict) {
    out << '{';
    member(out, "version", std::string{version()});
    member(out, "verdict", name_of(verdict));
    out << "\"files\":";
    print_drivers(out, files);
    out << "}\n";
}

}
