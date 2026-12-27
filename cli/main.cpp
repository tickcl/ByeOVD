#include <windows.h>

#include <byeovd/byeovd.hpp>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "output.hpp"

namespace {

constexpr int kExitNoFindings = 0;
constexpr int kExitDetected = 1;
constexpr int kExitUsage = 2;
constexpr int kExitInconclusive = 3;

constexpr std::string_view kUsage =
    "usage: byeovd_cli [options] [file ...]\n"
    "Without files, checks the loaded drivers. With files, checks those.\n"
    "  --all                list every driver, not only findings\n"
    "  --json               machine readable report\n"
    "  --online-revocation  allow network access to check revocation\n"
    "  --test-sha256 <hex>  treat a file with this SHA256 as vulnerable\n"
    "  --terminate          end the process on a detection (policy demo)\n"
    "exit code: 0 no findings, 1 detected, 2 usage, 3 inconclusive\n";

struct Arguments {
    byeovd::ScanOptions options;
    std::vector<std::filesystem::path> files;
    bool all = false;
    bool json = false;
};

std::optional<Arguments> parse(int argc, wchar_t* argv[]) {
    Arguments arguments;
    // The CLI prints the whole report itself.
    arguments.options.log = [](std::string_view) {};
    for (int i = 1; i < argc; ++i) {
        const std::wstring_view argument = argv[i];
        if (argument == L"--all") {
            arguments.all = true;
        } else if (argument == L"--json") {
            arguments.json = true;
        } else if (argument == L"--online-revocation") {
            arguments.options.signature.online_revocation = true;
        } else if (argument == L"--terminate") {
            arguments.options.action = byeovd::Action::terminate;
        } else if (argument == L"--test-sha256" && i + 1 < argc) {
            const std::wstring_view hex = argv[++i];
            if (hex.size() != 64 ||
                hex.find_first_not_of(L"0123456789abcdefABCDEF") !=
                    std::wstring_view::npos) {
                return std::nullopt;
            }
            std::string narrow;
            for (const wchar_t c : hex) {
                narrow += static_cast<char>(c);
            }
            arguments.options.additional.push_back(
                {byeovd::HashKind::file_sha256, std::move(narrow), "test entry",
                 byeovd::DriverCategory::vulnerable});
        } else if (argument.starts_with(L"--")) {
            return std::nullopt;
        } else {
            arguments.files.emplace_back(argument);
        }
    }
    return arguments;
}

}  // namespace

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    std::optional<Arguments> arguments = parse(argc, argv);
    if (!arguments) {
        std::cerr << kUsage;
        return kExitUsage;
    }

    if (!arguments->files.empty()) {
        for (const auto& file : arguments->files) {
            byeovd::cli::print_file(std::cout, file, arguments->options);
        }
        return kExitNoFindings;
    }

    if (arguments->options.action == byeovd::Action::terminate) {
        // Termination skips everything after scan, so report from the callback.
        arguments->options.on_result = [](const byeovd::Report& report) {
            byeovd::cli::print_text(std::cout, report, false);
            std::cout.flush();
        };
    }
    const byeovd::Report report = byeovd::scan(arguments->options);
    if (arguments->json) {
        byeovd::cli::print_json(std::cout, report);
    } else {
        byeovd::cli::print_text(std::cout, report, arguments->all);
    }

    switch (report.verdict) {
        case byeovd::Verdict::no_findings:
            return kExitNoFindings;
        case byeovd::Verdict::detected:
            return kExitDetected;
        case byeovd::Verdict::inconclusive:
            break;
    }
    return kExitInconclusive;
}
