// stats 模块单元测试（验收点见 docs/interfaces/04-module-split.md 4.3）。

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "probe/stats.hpp"
#include "probe/types.hpp"

namespace {

int g_failures = 0;

void report_failure(const char* file, int line, const std::string& message) {
    std::printf("FAIL %s:%d: %s\n", file, line, message.c_str());
    ++g_failures;
}

#define CHECK_TRUE(expr)                                                        \
    do {                                                                        \
        if (!(expr)) {                                                          \
            report_failure(__FILE__, __LINE__, "expected true: " #expr);        \
        }                                                                       \
    } while (false)

#define CHECK_EQ(actual, expected)                                              \
    do {                                                                        \
        const auto actual_value = (actual);                                     \
        const auto expected_value = (expected);                                 \
        if (!(actual_value == expected_value)) {                                \
            report_failure(__FILE__, __LINE__,                                  \
                           std::string("expected ") + #actual + " == " + #expected); \
        }                                                                       \
    } while (false)

class NullLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string&) override {}
};

std::unique_ptr<probe::IStats> make_stats(NullLogger& logger) {
    std::string error;
    std::unique_ptr<probe::IStats> stats = probe::create_stats(logger, error);
    if (!stats) {
        report_failure(__FILE__, __LINE__, "create_stats returned null");
    }
    return stats;
}

void test_counters() {
    NullLogger logger;
    std::unique_ptr<probe::IStats> stats = make_stats(logger);
    if (!stats) {
        return;
    }
    stats->on_captured(100);
    stats->on_captured(60);
    stats->on_matched(120);
    stats->on_filtered_out(40);
    stats->on_accepted(100);
    stats->on_queue_drop(20);
    stats->on_all_down_drop(0);

    const probe::StatsSnapshot snapshot = stats->snapshot();
    CHECK_EQ(snapshot.captured.packets, static_cast<std::uint64_t>(2));
    CHECK_EQ(snapshot.captured.bytes, static_cast<std::uint64_t>(160));
    CHECK_EQ(snapshot.matched.packets, static_cast<std::uint64_t>(1));
    CHECK_EQ(snapshot.matched.bytes, static_cast<std::uint64_t>(120));
    CHECK_EQ(snapshot.filtered_out.bytes, static_cast<std::uint64_t>(40));
    CHECK_EQ(snapshot.accepted.bytes, static_cast<std::uint64_t>(100));
    CHECK_EQ(snapshot.queue_drops.bytes, static_cast<std::uint64_t>(20));
    CHECK_EQ(snapshot.all_down_drops.packets, static_cast<std::uint64_t>(1));

    // 关系式（02-module-contracts 6）：captured = matched + filtered_out。
    CHECK_EQ(snapshot.captured.bytes,
             snapshot.matched.bytes + snapshot.filtered_out.bytes);
}

void test_engine_counters() {
    NullLogger logger;
    std::unique_ptr<probe::IStats> stats = make_stats(logger);
    if (!stats) {
        return;
    }
    stats->on_sent(probe::Engine::kZeek, 500);
    stats->on_send_error(probe::Engine::kZeek, 60);
    stats->on_mtu_error(probe::Engine::kZeek, 9000);
    stats->on_unavailable_drop(probe::Engine::kZeek, 30);
    stats->on_sent(probe::Engine::kZeek, 100);

    const probe::StatsSnapshot snapshot = stats->snapshot();
    const std::size_t zeek = probe::engine_index(probe::Engine::kZeek);

    CHECK_EQ(snapshot.engines.size(), static_cast<std::size_t>(1));
    CHECK_EQ(snapshot.engines[zeek].sent.bytes, static_cast<std::uint64_t>(600));
    CHECK_EQ(snapshot.engines[zeek].sent.packets, static_cast<std::uint64_t>(2));
    CHECK_EQ(snapshot.engines[zeek].send_errors.bytes, static_cast<std::uint64_t>(60));
    // EMSGSIZE 单列，不得计入 send_errors（需求基线 8.3.4）。
    CHECK_EQ(snapshot.engines[zeek].mtu_errors.bytes, static_cast<std::uint64_t>(9000));
    CHECK_EQ(snapshot.engines[zeek].unavailable_drops.bytes, static_cast<std::uint64_t>(30));
}

void test_uptime() {
    NullLogger logger;
    std::unique_ptr<probe::IStats> stats = make_stats(logger);
    if (!stats) {
        return;
    }
    const std::uint64_t first = stats->snapshot().uptime_ms;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    const std::uint64_t second = stats->snapshot().uptime_ms;
    CHECK_TRUE(second >= first);
    CHECK_TRUE(second >= 5);
}

void test_sampling_rates() {
    NullLogger logger;
    std::unique_ptr<probe::IStats> stats = make_stats(logger);
    if (!stats) {
        return;
    }
    CHECK_TRUE(stats->start_sampling().ok());
    CHECK_TRUE(stats->start_sampling().ok());  // 幂等

    stats->on_captured(1500);
    stats->on_sent(probe::Engine::kZeek, 1500);
    // 第一个采样点只做基线（增量记 0），第二个采样点记录本秒增量。
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    stats->on_captured(1500);
    stats->on_sent(probe::Engine::kZeek, 1500);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));

    const probe::StatsSnapshot snapshot = stats->snapshot();
    CHECK_EQ(snapshot.captured_rates.last_1s.bytes, static_cast<std::uint64_t>(1500));
    CHECK_EQ(snapshot.captured_rates.last_1s.packets, static_cast<std::uint64_t>(1));
    CHECK_EQ(snapshot.engines[probe::engine_index(probe::Engine::kZeek)].sent_rates.last_1s.bytes,
             static_cast<std::uint64_t>(1500));
    // 5s/60s 窗口不足时按已有完整桶平均：两个完整桶 = (0 + 1500) / 2。
    CHECK_EQ(snapshot.captured_rates.last_5s.bytes, static_cast<std::uint64_t>(750));
    CHECK_EQ(snapshot.captured_rates.last_60s.bytes, static_cast<std::uint64_t>(750));

    stats->stop_sampling();
    stats->stop_sampling();  // 幂等
}

void test_concurrent_snapshot() {
    NullLogger logger;
    std::unique_ptr<probe::IStats> stats = make_stats(logger);
    if (!stats) {
        return;
    }
    CHECK_TRUE(stats->start_sampling().ok());

    constexpr int kThreads = 4;
    constexpr int kPerThread = 500;
    std::vector<std::thread> workers;
    for (int index = 0; index < kThreads; ++index) {
        workers.emplace_back([&stats] {
            for (int iteration = 0; iteration < kPerThread; ++iteration) {
                stats->on_captured(64);
                stats->on_matched(64);
                stats->on_sent(probe::Engine::kZeek, 64);
                const probe::StatsSnapshot snapshot = stats->snapshot();
                if (snapshot.captured.packets > 100000000) {
                    report_failure(__FILE__, __LINE__, "implausible counter value");
                }
            }
        });
    }
    for (std::thread& worker : workers) {
        worker.join();
    }
    const probe::StatsSnapshot snapshot = stats->snapshot();
    CHECK_EQ(snapshot.captured.packets, static_cast<std::uint64_t>(kThreads * kPerThread));
    CHECK_EQ(snapshot.captured.bytes, static_cast<std::uint64_t>(kThreads * kPerThread * 64));
    CHECK_EQ(snapshot.engines[probe::engine_index(probe::Engine::kZeek)].sent.packets,
             static_cast<std::uint64_t>(kThreads * kPerThread));
    stats->stop_sampling();
}

void test_flow_counters() {
    NullLogger logger;
    std::unique_ptr<probe::IStats> stats = make_stats(logger);
    if (!stats) {
        return;
    }
    stats->on_flow_event(probe::FlowEvent::kNew);
    stats->on_flow_event(probe::FlowEvent::kNew);
    stats->on_flow_event(probe::FlowEvent::kHit);
    stats->on_flow_event(probe::FlowEvent::kDeny);
    stats->on_flow_event(probe::FlowEvent::kDenyCacheHit);
    stats->on_flow_event(probe::FlowEvent::kDenyCacheEvict);
    stats->on_flow_event(probe::FlowEvent::kTimeout);
    stats->on_flow_event(probe::FlowEvent::kEvict);
    stats->on_flow_event(probe::FlowEvent::kCapacityDrop);
    stats->on_flow_event(probe::FlowEvent::kInternalError);
    stats->on_flow_event(probe::FlowEvent::kNoSnapshot);
    stats->on_flow_event(probe::FlowEvent::kDispatchError);
    stats->on_flow_event(probe::FlowEvent::kMalformedFrame);
    stats->on_flow_event(probe::FlowEvent::kFragmentBuffered);
    stats->on_flow_event(probe::FlowEvent::kFragmentReleased);
    stats->on_flow_event(probe::FlowEvent::kFragmentDropped);
    stats->on_flow_event(probe::FlowEvent::kFragmentOverflow);
    stats->on_flow_event(probe::FlowEvent::kFragmentTimeout);
    probe::FlowGauges gauges;
    gauges.active_flows = 7;
    gauges.deny_cache_entries = 3;
    gauges.buffered_fragments = 2;
    gauges.buffered_fragment_bytes = 256;
    stats->on_flow_gauges(gauges);

    const probe::FlowCounters counters = stats->snapshot().flow;
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(2));
    CHECK_EQ(counters.hits, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.denied, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.deny_cache_hits, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.deny_cache_evictions, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.timeouts, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.evictions, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.capacity_drops, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.internal_errors, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.no_snapshot, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.dispatch_errors, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.malformed_frames, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.fragments_buffered, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.fragments_released, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.fragments_dropped, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.fragment_overflows, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.fragment_timeouts, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.active_flows, static_cast<std::uint64_t>(7));
    CHECK_EQ(counters.deny_cache_entries, static_cast<std::uint64_t>(3));
    CHECK_EQ(counters.buffered_fragments, static_cast<std::uint64_t>(2));
    CHECK_EQ(counters.buffered_fragment_bytes, static_cast<std::uint64_t>(256));
}

}  // namespace

// FEAT-06b：业务状态机快照由 IStats::on_business_status 发布，health/stats 共读。
void test_business_status() {
    NullLogger logger;
    std::unique_ptr<probe::IStats> stats = make_stats(logger);
    if (!stats) {
        return;
    }

    // 未发布时的默认值：stopped（启动路径会在 API 起来前发布真实状态）。
    probe::StatsSnapshot snapshot = stats->snapshot();
    CHECK_TRUE(snapshot.business.state == probe::BusinessState::kStopped);
    CHECK_TRUE(snapshot.business.capture_state == probe::CaptureRuntimeState::kStopped);
    CHECK_FALSE(snapshot.business.control_enabled);
    CHECK_EQ(snapshot.business.since_ms, static_cast<std::int64_t>(0));

    probe::BusinessStatus status;
    status.state = probe::BusinessState::kStopped;
    status.capture_state = probe::CaptureRuntimeState::kStopped;
    status.reason = "kafka_unavailable";
    status.since_ms = 1700000000123;
    status.control_enabled = true;
    status.last_error = "capture open failed: boom";
    stats->on_business_status(status);
    snapshot = stats->snapshot();
    CHECK_TRUE(snapshot.business.state == probe::BusinessState::kStopped);
    CHECK_EQ(snapshot.business.reason, std::string("kafka_unavailable"));
    CHECK_EQ(snapshot.business.since_ms, static_cast<std::int64_t>(1700000000123));
    CHECK_TRUE(snapshot.business.control_enabled);
    CHECK_EQ(snapshot.business.last_error, std::string("capture open failed: boom"));

    // 后续发布覆盖旧值（清空 reason/last_error 由业务控制器负责）。
    status.state = probe::BusinessState::kRunning;
    status.capture_state = probe::CaptureRuntimeState::kRunning;
    status.reason.clear();
    status.last_error.clear();
    status.since_ms = 1700000000999;
    stats->on_business_status(status);
    snapshot = stats->snapshot();
    CHECK_TRUE(snapshot.business.state == probe::BusinessState::kRunning);
    CHECK_TRUE(snapshot.business.capture_state == probe::CaptureRuntimeState::kRunning);
    CHECK_TRUE(snapshot.business.reason.empty());
    CHECK_TRUE(snapshot.business.last_error.empty());
    CHECK_EQ(snapshot.business.since_ms, static_cast<std::int64_t>(1700000000999));
}

// FEAT-06b：spool.handoff gauge 由 spool 发布、stats 快照原样带出（health/stats 同源）。
void test_spool_handoff_gauges() {
    NullLogger logger;
    std::unique_ptr<probe::IStats> stats = make_stats(logger);
    if (!stats) {
        return;
    }
    probe::SpoolGauges gauges;
    gauges.enabled = true;
    gauges.running = true;
    gauges.state = probe::SpoolState::kNormal;
    gauges.handoff_enabled = true;
    gauges.handoff_dir = "/xbits/data/spool-ready";
    gauges.handoff_linked_segments = 2;
    gauges.handoff_pending_links = 1;
    gauges.handoff_errors = 3;
    gauges.handoff_last_error = "cannot create handoff link";
    stats->on_spool_gauges(gauges);

    const probe::StatsSnapshot snapshot = stats->snapshot();
    CHECK_TRUE(snapshot.spool.handoff_enabled);
    CHECK_EQ(snapshot.spool.handoff_dir, std::string("/xbits/data/spool-ready"));
    CHECK_EQ(snapshot.spool.handoff_linked_segments, static_cast<std::uint64_t>(2));
    CHECK_EQ(snapshot.spool.handoff_pending_links, static_cast<std::uint64_t>(1));
    CHECK_EQ(snapshot.spool.handoff_errors, static_cast<std::uint64_t>(3));
    CHECK_EQ(snapshot.spool.handoff_last_error,
             std::string("cannot create handoff link"));
}

int main() {
    test_counters();
    test_engine_counters();
    test_uptime();
    test_sampling_rates();
    test_concurrent_snapshot();
    test_flow_counters();
    test_business_status();
    test_spool_handoff_gauges();

    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("stats: all checks passed\n");
    return 0;
}
