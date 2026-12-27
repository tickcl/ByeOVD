#include "internal.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>

namespace byeovd {
namespace detail {

std::optional<Checked<std::vector<DriverReport>>> MonitorMemory::next(
    const MonitorProbes& probes, const std::function<bool()>& cancelled) {
    const Checked<std::vector<LoadedDriver>> drivers = probes.enumerate();
    if (!drivers.known()) {
        if (list_failed_) {
            return std::nullopt;
        }
        list_failed_ = true;
        return *drivers.error();
    }
    list_failed_ = false;

    std::map<std::wstring, Seen> current;
    std::vector<DriverReport> news;
    for (const LoadedDriver& driver : *drivers.value()) {
        if (cancelled()) {
            return std::nullopt;
        }
        const auto stamp = driver.file.known()
                               ? probes.stamp(*driver.file.value())
                               : std::nullopt;
        const auto before = seen_.find(driver.reported_path);
        const bool same_file =
            before != seen_.end() && before->second.stamp == stamp;
        if (same_file && before->second.settled) {
            current.insert(*before);
            continue;
        }
        DriverReport report = probes.check(driver);
        const bool settled =
            report.hashes.sha256.known() && report.signature.signature.known();
        current.insert_or_assign(driver.reported_path,
                                 Seen{stamp, settled, report.verdict});
        if (!same_file || before->second.verdict != report.verdict) {
            news.push_back(std::move(report));
        }
    }
    seen_ = std::move(current);
    if (news.empty()) {
        return std::nullopt;
    }
    return news;
}

}

namespace {

constexpr std::chrono::milliseconds kShortestInterval{100};
constexpr std::chrono::milliseconds kLongestInterval = std::chrono::hours{24};

std::chrono::milliseconds clamp_interval(
    std::chrono::milliseconds interval) noexcept {
    return std::clamp(interval, kShortestInterval, kLongestInterval);
}

std::optional<detail::FileStamp> stamp_of(const std::filesystem::path& file) {
    std::error_code error;
    const auto size = std::filesystem::file_size(file, error);
    if (error) {
        return std::nullopt;
    }
    const auto written = std::filesystem::last_write_time(file, error);
    if (error) {
        return std::nullopt;
    }
    return detail::FileStamp{
        size, static_cast<std::uint64_t>(written.time_since_epoch().count())};
}

}

struct Monitor::State {
    explicit State(MonitorOptions initial)
        : options(std::move(initial.scan)),
          interval(clamp_interval(initial.interval)) {}

    const ScanOptions options;
    std::mutex mutex;
    std::condition_variable signal;
    std::chrono::milliseconds interval;
    std::atomic<std::thread::id> worker{};
    bool active = false;
    bool stopping = false;
    bool paused = false;
    bool wake = false;

    bool on_worker() const noexcept {
        return worker.load() == std::this_thread::get_id();
    }

    bool cancelled() noexcept {
        const std::lock_guard lock(mutex);
        return stopping || paused;
    }

    void wait_for_turn(std::unique_lock<std::mutex>& lock) {
        const auto since = std::chrono::steady_clock::now();
        while (!stopping) {
            if (paused) {
                signal.wait(lock);
                continue;
            }
            const auto due = since + interval;
            if (wake || std::chrono::steady_clock::now() >= due) {
                return;
            }
            signal.wait_until(lock, due);
        }
    }

    void cycle(detail::MonitorMemory& memory) noexcept {
        std::optional<Checked<std::vector<DriverReport>>> news;
        try {
            const detail::MonitorProbes probes{
                [] { return enumerate_drivers(); }, stamp_of,
                [this](const LoadedDriver& driver) {
                    return detail::check_driver(driver, options);
                }};
            news = memory.next(probes, [this] { return cancelled(); });
        } catch (...) {
            news = CheckError{Stage::enumeration, ERROR_NOT_ENOUGH_MEMORY};
        }
        if (!news) {
            return;
        }
        const Verdict verdict = detail::judge_report(*news);
        const Report report{std::move(*news), query_system_state(), verdict};
        detail::apply_policy(report, options, detail::terminate_host);
    }

    void run() noexcept {
        worker.store(std::this_thread::get_id());
        detail::MonitorMemory memory;
        std::unique_lock lock(mutex);
        while (true) {
            wait_for_turn(lock);
            if (stopping) {
                break;
            }
            wake = false;
            lock.unlock();
            cycle(memory);
            lock.lock();
        }
        active = false;
    }

    template <typename Change>
    void update(Change change) noexcept {
        {
            const std::lock_guard lock(mutex);
            change();
        }
        signal.notify_all();
    }
};

Monitor::Monitor(MonitorOptions options)
    : state_(std::make_shared<State>(std::move(options))) {}

Monitor::~Monitor() {
    stop();
    if (worker_.joinable()) {
        worker_.detach();
    }
}

bool Monitor::start() noexcept {
    if (state_->on_worker()) {
        return running();
    }
    const std::lock_guard control(control_);
    if (running()) {
        return true;
    }
    if (worker_.joinable()) {
        worker_.join();
    }
    state_->update([this] {
        state_->active = true;
        state_->stopping = false;
        state_->wake = true;
    });
    try {
        worker_ = std::thread([state = state_] { state->run(); });
    } catch (...) {
        state_->update([this] { state_->active = false; });
        return false;
    }
    return true;
}

void Monitor::stop() noexcept {
    state_->update([this] { state_->stopping = true; });
    if (state_->on_worker()) {
        return;
    }
    const std::lock_guard control(control_);
    if (worker_.joinable()) {
        worker_.join();
        state_->worker.store(std::thread::id{});
    }
}

void Monitor::pause() noexcept {
    state_->update([this] { state_->paused = true; });
}

void Monitor::resume() noexcept {
    state_->update([this] {
        state_->wake = state_->wake || state_->paused;
        state_->paused = false;
    });
}

void Monitor::scan_now() noexcept {
    state_->update([this] { state_->wake = true; });
}

void Monitor::set_interval(std::chrono::milliseconds interval) noexcept {
    state_->update(
        [this, interval] { state_->interval = clamp_interval(interval); });
}

bool Monitor::running() const noexcept {
    const std::lock_guard lock(state_->mutex);
    return state_->active && !state_->stopping;
}

bool Monitor::paused() const noexcept {
    const std::lock_guard lock(state_->mutex);
    return state_->paused;
}

}
