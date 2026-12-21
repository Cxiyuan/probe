// stats 模块：计数与速率（契约 probe/stats.hpp，口径见 02-module-contracts.md 第 6 节）。
//
// 并发模型（契约强制）：
//  - 所有 on_* 只做 std::atomic relaxed 累加，不加锁；
//  - snapshot() 只做 relaxed 读；速率字段由采样线程独占写入、由独立的 rates 互斥锁保护，
//    该锁不与任何 on_* 共享，因此 snapshot 不会阻塞收包路径；
//  - 允许非严格一致视图（同一时刻各计数的读写不构成事务）。

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

#include "probe/stats.hpp"
#include "probe/types.hpp"

namespace probe {
namespace {

constexpr std::size_t kBucketCount = 60;
constexpr std::chrono::milliseconds kSampleInterval{1000};

struct Bucket {
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
};

struct AtomicCounter {
    std::atomic<std::uint64_t> packets{0};
    std::atomic<std::uint64_t> bytes{0};

    void add(std::size_t size) noexcept {
        packets.fetch_add(1, std::memory_order_relaxed);
        bytes.fetch_add(static_cast<std::uint64_t>(size), std::memory_order_relaxed);
    }

    Counter load() const noexcept {
        Counter out;
        out.packets = packets.load(std::memory_order_relaxed);
        out.bytes = bytes.load(std::memory_order_relaxed);
        return out;
    }
};

struct AtomicEngineCounters {
    AtomicCounter sent;
    AtomicCounter send_errors;
    AtomicCounter mtu_errors;
    AtomicCounter unavailable_drops;
};

// 每秒增量环形缓冲；只由采样线程访问。
struct Series {
    std::array<Bucket, kBucketCount> buckets{};
    std::size_t head = 0;
    std::size_t filled = 0;
    Counter previous{};
    bool primed = false;

    void push(const Counter& total) noexcept {
        Bucket bucket;
        if (!primed) {
            // 首个采样点没有前值可减，记 0 增量（不把历史总量算成 1 秒内的流量）。
            primed = true;
        } else {
            bucket.packets = total.packets - previous.packets;
            bucket.bytes = total.bytes - previous.bytes;
        }
        previous = total;
        buckets[head] = bucket;
        head = (head + 1) % kBucketCount;
        if (filled < kBucketCount) {
            ++filled;
        }
    }

    // 最近 window 个完整桶的每秒平均值；不足窗口时按已有完整桶平均，0 桶为 0。
    Counter average(std::size_t window) const noexcept {
        Counter out;
        if (filled == 0 || window == 0) {
            return out;
        }
        const std::size_t count = std::min(window, filled);
        std::uint64_t packets = 0;
        std::uint64_t bytes = 0;
        for (std::size_t index = 0; index < count; ++index) {
            const std::size_t position = (head + kBucketCount - 1 - index) % kBucketCount;
            packets += buckets[position].packets;
            bytes += buckets[position].bytes;
        }
        out.packets = packets / count;
        out.bytes = bytes / count;
        return out;
    }

    Rates rates() const noexcept {
        Rates out;
        out.last_1s = average(1);
        out.last_5s = average(5);
        out.last_60s = average(60);
        return out;
    }

    void reset() noexcept {
        buckets.fill(Bucket{});
        head = 0;
        filled = 0;
        previous = Counter{};
        primed = false;
    }
};

// 采样线程写、snapshot 读；该互斥锁不与 on_* 共享。
struct RateCache {
    std::mutex mutex;
    Rates captured;
    std::array<Rates, kEngineCount> engines{};
};

class Stats final : public IStats {
public:
    explicit Stats(ILogger& logger)
        : logger_(logger), started_at_(std::chrono::steady_clock::now()) {}

    ~Stats() override {
        stop_sampling();
    }

    void on_captured(std::size_t bytes) noexcept override { captured_.add(bytes); }
    void on_matched(std::size_t bytes) noexcept override { matched_.add(bytes); }
    void on_filtered_out(std::size_t bytes) noexcept override { filtered_out_.add(bytes); }
    void on_accepted(std::size_t bytes) noexcept override { accepted_.add(bytes); }
    void on_queue_drop(std::size_t bytes) noexcept override { queue_drops_.add(bytes); }
    void on_all_down_drop(std::size_t bytes) noexcept override { all_down_drops_.add(bytes); }

    void on_sent(Engine engine, std::size_t bytes) noexcept override {
        if (engine_slot(engine) != nullptr) {
            engine_slot(engine)->sent.add(bytes);
        }
    }

    void on_send_error(Engine engine, std::size_t bytes) noexcept override {
        if (engine_slot(engine) != nullptr) {
            engine_slot(engine)->send_errors.add(bytes);
        }
    }

    void on_mtu_error(Engine engine, std::size_t bytes) noexcept override {
        if (engine_slot(engine) != nullptr) {
            engine_slot(engine)->mtu_errors.add(bytes);
        }
    }

    void on_unavailable_drop(Engine engine, std::size_t bytes) noexcept override {
        if (engine_slot(engine) != nullptr) {
            engine_slot(engine)->unavailable_drops.add(bytes);
        }
    }

    StatsSnapshot snapshot() const override {
        StatsSnapshot out;
        const auto now = std::chrono::steady_clock::now();
        out.uptime_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(now - started_at_).count());
        out.captured = captured_.load();
        out.matched = matched_.load();
        out.filtered_out = filtered_out_.load();
        out.accepted = accepted_.load();
        out.queue_drops = queue_drops_.load();
        out.all_down_drops = all_down_drops_.load();
        for (std::size_t index = 0; index < kEngineCount; ++index) {
            out.engines[index].sent = engines_[index].sent.load();
            out.engines[index].send_errors = engines_[index].send_errors.load();
            out.engines[index].mtu_errors = engines_[index].mtu_errors.load();
            out.engines[index].unavailable_drops = engines_[index].unavailable_drops.load();
        }
        {
            std::lock_guard<std::mutex> guard(rates_.mutex);
            out.captured_rates = rates_.captured;
            for (std::size_t index = 0; index < kEngineCount; ++index) {
                out.engines[index].sent_rates = rates_.engines[index];
            }
        }
        return out;
    }

    OpResult start_sampling() override {
        std::lock_guard<std::mutex> guard(control_mutex_);
        if (sampling_) {
            return OpResult::success();  // 幂等
        }
        stop_requested_ = false;
        try {
            sampler_ = std::thread(&Stats::sample_loop, this);
        } catch (const std::exception& error) {
            return OpResult::failure(OpStatus::kInternal,
                                     std::string("cannot start sampling thread: ") + error.what());
        }
        sampling_ = true;
        logger_.log(LogLevel::kDebug, "stats: sampling started");
        return OpResult::success();
    }

    void stop_sampling() override {
        std::thread worker;
        {
            std::lock_guard<std::mutex> guard(control_mutex_);
            if (!sampling_) {
                return;
            }
            stop_requested_ = true;
            worker = std::move(sampler_);
        }
        control_cv_.notify_all();
        if (worker.joinable()) {
            worker.join();
        }
        std::lock_guard<std::mutex> guard(control_mutex_);
        sampling_ = false;
        logger_.log(LogLevel::kDebug, "stats: sampling stopped");
    }

private:
    AtomicEngineCounters* engine_slot(Engine engine) noexcept {
        const std::size_t index = engine_index(engine);
        if (index >= kEngineCount) {
            return nullptr;
        }
        return &engines_[index];
    }

    void sample_loop() {
        while (true) {
            {
                std::unique_lock<std::mutex> lock(control_mutex_);
                const bool stopping = control_cv_.wait_for(
                    lock, kSampleInterval, [this] { return stop_requested_; });
                if (stopping) {
                    return;
                }
            }
            sample_once();
        }
    }

    void sample_once() {
        const Counter captured = captured_.load();
        captured_series_.push(captured);
        std::array<Rates, kEngineCount> engine_rates{};
        for (std::size_t index = 0; index < kEngineCount; ++index) {
            const Counter sent = engines_[index].sent.load();
            engine_series_[index].push(sent);
            engine_rates[index] = engine_series_[index].rates();
        }
        const Rates captured_rates = captured_series_.rates();
        {
            std::lock_guard<std::mutex> guard(rates_.mutex);
            rates_.captured = captured_rates;
            rates_.engines = engine_rates;
        }
    }

    ILogger& logger_;
    std::chrono::steady_clock::time_point started_at_;

    AtomicCounter captured_;
    AtomicCounter matched_;
    AtomicCounter filtered_out_;
    AtomicCounter accepted_;
    AtomicCounter queue_drops_;
    AtomicCounter all_down_drops_;
    std::array<AtomicEngineCounters, kEngineCount> engines_{};

    mutable RateCache rates_;

    std::mutex control_mutex_;
    std::condition_variable control_cv_;
    std::thread sampler_;
    bool sampling_ = false;
    bool stop_requested_ = false;

    // 仅采样线程访问。
    Series captured_series_;
    std::array<Series, kEngineCount> engine_series_{};
};

}  // namespace

std::unique_ptr<IStats> create_stats(ILogger& logger, std::string& error) {
    (void)error;  // 构造本身不会失败；保留参数以匹配契约签名。
    return std::make_unique<Stats>(logger);
}

}  // namespace probe
