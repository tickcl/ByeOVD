#include <windows.h>

#include <atomic>
#include <byeovd/byeovd.hpp>
#include <chrono>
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
    "  --monitor            keep checking drivers until Ctrl+C\n"
    "  --interval <sec>     time between checks with --monitor, default 5\n"
    "exit code: 0 no findings, 1 detected, 2 usage, 3 inconclusive\n";

struct Arguments {
    byeovd::ScanOptions options;
    std::vector<std::filesystem::path> files;
    bool all = false;
    bool json = false;
    bool monitor = false;
    std::chrono::seconds interval{5};
};

HANDLE stop_requested = nullptr;

BOOL WINAPI request_stop(DWORD) {
    SetEvent(stop_requested);
    return TRUE;
}

std::optional<std::chrono::seconds> parse_seconds(std::wstring_view text) {
    if (text.empty() || text.size() > 5 ||
        text.find_first_not_of(L"0123456789") != std::wstring_view::npos) {
        return std::nullopt;
    }
    const long value = std::stol(std::wstring{text});
    if (value == 0) {
        return std::nullopt;
    }
    return std::chrono::seconds{value};
}

int exit_code(byeovd::Verdict verdict) {
    switch (verdict) {
        case byeovd::Verdict::no_findings:
            return kExitNoFindings;
        case byeovd::Verdict::detected:
            return kExitDetected;
        case byeovd::Verdict::inconclusive:
            break;
    }
    return kExitInconclusive;
}

byeovd::Verdict worst(byeovd::Verdict left, byeovd::Verdict right) {
    using enum byeovd::Verdict;
    if (left == detected || right == detected) {
        return detected;
    }
    return left == inconclusive || right == inconclusive ? inconclusive
                                                         : no_findings;
}

int run_files(const Arguments& arguments) {
    std::vector<byeovd::DriverReport> reports;
    byeovd::Verdict verdict = byeovd::Verdict::no_findings;
    for (const auto& file : arguments.files) {
        const auto checked = byeovd::check_file(
            file, arguments.options.additional, arguments.options.signature);
        if (!checked.known()) {
            std::cerr << "cannot check a file (error "
                      << checked.error()->win32_code << ")\n";
            verdict = worst(verdict, byeovd::Verdict::inconclusive);
            continue;
        }
        verdict = worst(verdict, checked.value()->verdict);
        reports.push_back(*checked.value());
        if (!arguments.json) {
            byeovd::cli::print_file(std::cout, reports.back());
        }
    }
    if (arguments.json) {
        byeovd::cli::print_files_json(std::cout, reports, verdict);
    }
    return exit_code(verdict);
}

int run_monitor(const Arguments& arguments) {
    stop_requested = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (stop_requested == nullptr ||
        !SetConsoleCtrlHandler(request_stop, TRUE)) {
        std::cerr << "cannot wait for Ctrl+C\n";
        return kExitInconclusive;
    }

    std::atomic<bool> detected = false;
    std::atomic<bool> inconclusive = false;
    byeovd::MonitorOptions options{arguments.options, arguments.interval};
    if (options.scan.action == byeovd::Action::log) {
        options.scan.action = byeovd::Action::callback;
    }
    options.scan.on_result = [&](const byeovd::Report& report) {
        detected = detected || report.verdict == byeovd::Verdict::detected;
        inconclusive =
            inconclusive || report.verdict == byeovd::Verdict::inconclusive;
        if (arguments.json) {
            byeovd::cli::print_json(std::cout, report);
        } else {
            byeovd::cli::print_text(std::cout, report, arguments.all);
        }
        std::cout.flush();
    };

    byeovd::Monitor monitor(std::move(options));
    if (!monitor.start()) {
        std::cerr << "cannot start the monitor\n";
        return kExitInconclusive;
    }
    std::cerr << "monitoring, press Ctrl+C to stop\n";
    WaitForSingleObject(stop_requested, INFINITE);
    monitor.stop();

    if (detected) {
        return kExitDetected;
    }
    return inconclusive ? kExitInconclusive : kExitNoFindings;
}

std::optional<Arguments> parse(int argc, wchar_t* argv[]) {
    Arguments arguments;
    arguments.options.log = [](std::string_view) {};
    for (int i = 1; i < argc; ++i) {
        const std::wstring_view argument = argv[i];
        if (argument == L"--all") {
            arguments.all = true;
        } else if (argument == L"--json") {
            arguments.json = true;
        } else if (argument == L"--monitor") {
            arguments.monitor = true;
        } else if (argument == L"--interval" && i + 1 < argc) {
            const auto seconds = parse_seconds(argv[++i]);
            if (!seconds) {
                return std::nullopt;
            }
            arguments.interval = *seconds;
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
    if (arguments.monitor && !arguments.files.empty()) {
        return std::nullopt;
    }
    return arguments;
}

}

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    std::optional<Arguments> arguments = parse(argc, argv);
    if (!arguments) {
        std::cerr << kUsage;
        return kExitUsage;
    }

    if (!arguments->files.empty()) {
        return run_files(*arguments);
    }

    if (arguments->monitor) {
        return run_monitor(*arguments);
    }

    if (arguments->options.action == byeovd::Action::terminate) {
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

    return exit_code(report.verdict);
}
