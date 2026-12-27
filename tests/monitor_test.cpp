#include "internal.hpp"

#include <atomic>
#include <byeovd/byeovd.hpp>
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <thread>

using namespace std::chrono_literals;
using byeovd::Checked;
using byeovd::CheckError;
using byeovd::DriverReport;
using byeovd::LoadedDriver;
using byeovd::Monitor;
using byeovd::MonitorOptions;
using byeovd::Report;
using byeovd::Stage;
using byeovd::Verdict;
using byeovd::detail::FileStamp;
using byeovd::detail::MonitorMemory;
using byeovd::detail::MonitorProbes;

namespace {

struct Machine {
    std::vector<std::wstring> loaded;
    std::uint64_t written = 1;
    bool list_fails = false;
    bool readable = true;
    Verdict verdict = Verdict::no_findings;
    int checks = 0;

    MonitorProbes probes() {
        MonitorProbes probes;
        probes.enumerate = [this]() -> Checked<std::vector<LoadedDriver>> {
            if (list_fails) {
                return CheckError{Stage::enumeration, 5};
            }
            std::vector<LoadedDriver> drivers;
            for (const auto& name : loaded) {
                drivers.push_back({name, std::filesystem::path{name}});
            }
            return drivers;
        };
        probes.stamp = [this](const std::filesystem::path&) {
            return std::optional<FileStamp>{FileStamp{10, written}};
        };
        probes.check = [this](const LoadedDriver& driver) {
            ++checks;
            const CheckError error{Stage::hashing, 32};
            DriverReport report{driver.reported_path,
                                driver.file,
                                byeovd::detail::unknown_hashes(error),
                                error,
                                byeovd::detail::unknown_signature(error),
                                verdict};
            if (readable) {
                report.hashes.sha256 = byeovd::Sha256Digest{};
                report.signature.signature =
                    byeovd::Signature{byeovd::SignatureStatus::trusted,
                                      byeovd::SignatureSource::embedded};
            }
            return report;
        };
        return probes;
    }
};

std::size_t reported(MonitorMemory& memory, Machine& machine) {
    const auto news = memory.next(machine.probes(), [] { return false; });
    return news && news->known() ? news->value()->size() : 0;
}

bool wait_for(const std::atomic<int>& counter, int target) {
    const auto deadline = std::chrono::steady_clock::now() + 120s;
    while (counter < target && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(20ms);
    }
    return counter >= target;
}

MonitorOptions counting(std::atomic<int>& calls) {
    MonitorOptions options;
    options.interval = 100ms;
    options.scan.action = byeovd::Action::callback;
    options.scan.log = [](std::string_view) {};
    options.scan.on_result = [&calls](const Report&) { ++calls; };
    const auto kernel =
        byeovd::hash_file(L"C:\\Windows\\System32\\ntoskrnl.exe");
    options.scan.additional = {{byeovd::HashKind::file_sha256,
                                byeovd::to_hex(*kernel.sha256.value()), "test",
                                byeovd::DriverCategory::vulnerable}};
    return options;
}

}

TEST_CASE("a driver is checked and reported once") {
    Machine machine{{L"a.sys"}};
    MonitorMemory memory;

    CHECK(reported(memory, machine) == 1);
    CHECK(reported(memory, machine) == 0);
    CHECK(machine.checks == 1);
}

TEST_CASE("only the newly loaded driver is reported") {
    Machine machine{{L"a.sys"}};
    MonitorMemory memory;
    reported(memory, machine);
    machine.loaded.push_back(L"b.sys");

    CHECK(reported(memory, machine) == 1);
    CHECK(machine.checks == 2);
}

TEST_CASE("a driver that was unloaded and loaded again is checked again") {
    Machine machine{{L"a.sys"}};
    MonitorMemory memory;
    reported(memory, machine);
    machine.loaded.clear();
    reported(memory, machine);
    machine.loaded = {L"a.sys"};

    CHECK(reported(memory, machine) == 1);
}

TEST_CASE("a replaced driver file is checked again") {
    Machine machine{{L"a.sys"}};
    MonitorMemory memory;
    reported(memory, machine);
    machine.written = 2;

    CHECK(reported(memory, machine) == 1);
}

TEST_CASE("an unreadable driver is retried but not repeated") {
    Machine machine{{L"a.sys"}};
    machine.readable = false;
    machine.verdict = Verdict::inconclusive;
    MonitorMemory memory;

    CHECK(reported(memory, machine) == 1);
    CHECK(reported(memory, machine) == 0);
    CHECK(machine.checks == 2);

    machine.readable = true;
    machine.verdict = Verdict::detected;
    CHECK(reported(memory, machine) == 1);
}

TEST_CASE("a failing driver list is reported once per outage") {
    Machine machine{{L"a.sys"}};
    machine.list_fails = true;
    MonitorMemory memory;
    const auto never = [] { return false; };

    const auto first = memory.next(machine.probes(), never);
    REQUIRE(first.has_value());
    CHECK_FALSE(first->known());
    CHECK_FALSE(memory.next(machine.probes(), never).has_value());

    machine.list_fails = false;
    CHECK(reported(memory, machine) == 1);
    machine.list_fails = true;
    CHECK(memory.next(machine.probes(), never).has_value());
}

TEST_CASE("a cancelled cycle reports nothing and forgets nothing") {
    Machine machine{{L"a.sys"}};
    MonitorMemory memory;

    CHECK_FALSE(memory.next(machine.probes(), [] { return true; }).has_value());
    CHECK(reported(memory, machine) == 1);
}

TEST_CASE("the monitor reports once and does not repeat itself") {
    std::atomic<int> calls = 0;
    Monitor monitor(counting(calls));

    REQUIRE(monitor.start());
    CHECK(monitor.running());
    REQUIRE(wait_for(calls, 1));
    monitor.scan_now();
    std::this_thread::sleep_for(500ms);
    monitor.stop();

    CHECK(calls == 1);
    CHECK_FALSE(monitor.running());
}

TEST_CASE("a paused monitor waits for resume") {
    std::atomic<int> calls = 0;
    Monitor monitor(counting(calls));
    monitor.pause();

    REQUIRE(monitor.start());
    std::this_thread::sleep_for(500ms);
    CHECK(monitor.paused());
    CHECK(calls == 0);

    monitor.resume();
    CHECK(wait_for(calls, 1));
}

TEST_CASE("the host can stop the monitor from its callback") {
    std::atomic<int> calls = 0;
    MonitorOptions options = counting(calls);
    Monitor* handle = nullptr;
    options.scan.on_result = [&calls, &handle](const Report&) {
        handle->stop();
        ++calls;
    };
    Monitor monitor(std::move(options));
    handle = &monitor;

    REQUIRE(monitor.start());
    REQUIRE(wait_for(calls, 1));
    CHECK_FALSE(monitor.running());

    REQUIRE(monitor.start());
    CHECK(wait_for(calls, 2));
}

TEST_CASE("destroying a monitor during its first scan returns") {
    std::atomic<int> calls = 0;
    {
        Monitor monitor(counting(calls));
        REQUIRE(monitor.start());
    }
    CHECK(calls <= 1);
}
