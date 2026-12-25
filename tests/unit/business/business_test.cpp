// BusinessController 单元测试（FEAT-06b）。
//
// 状态文件走真实读取路径（与 API 共用 probe/connector_state.cpp 的观测实现），
// 停/恢复动作用 FakeActions 记录；时钟通过 BusinessControlOptions 注入（epoch 供
// since_ms，monotonic 供重试/恢复耗时）。不启动真实 capture/spool，不需要 root。

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <time.h>
#include <unistd.h>

#include "nlohmann/json.hpp"
#include "probe/business.hpp"
#include "probe/connector_state.hpp"
#include "probe/stats.hpp"

namespace {

using Json = nlohmann::json;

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

#define CHECK_FALSE(expr)                                                       \
    do {                                                                        \
        if ((expr)) {                                                           \
            report_failure(__FILE__, __LINE__, "expected false: " #expr);       \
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

class RecordingLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string& message) override {
        messages.push_back(message);
    }

    bool has(const std::string& needle) const {
        for (const std::string& message : messages) {
            if (message.find(needle) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    std::vector<std::string> messages;
};

class RecordingStats final : public probe::IStats {
public:
    void on_captured(std::size_t) noexcept override {}
    void on_matched(std::size_t) noexcept override {}
    void on_filtered_out(std::size_t) noexcept override {}
    void on_accepted(std::size_t) noexcept override {}
    void on_queue_drop(std::size_t) noexcept override {}
    void on_all_down_drop(std::size_t) noexcept override {}
    void on_sent(probe::Engine, std::size_t) noexcept override {}
    void on_send_error(probe::Engine, std::size_t) noexcept override {}
    void on_mtu_error(probe::Engine, std::size_t) noexcept override {}
    void on_unavailable_drop(probe::Engine, std::size_t) noexcept override {}

    void on_business_status(const probe::BusinessStatus& status) noexcept override {
        published = status;
        ++publish_count;
    }

    probe::StatsSnapshot snapshot() const override {
        probe::StatsSnapshot out;
        out.business = published;
        return out;
    }
    probe::OpResult start_sampling() override { return probe::OpResult::success(); }
    void stop_sampling() override {}

    probe::BusinessStatus published;
    int publish_count = 0;
};

struct FakeActions final : public probe::IBusinessActions {
    probe::OpResult stop_business(std::string& error) override {
        ++stop_calls;
        if (on_stop) {
            on_stop();
        }
        if (!stop_ok) {
            error = stop_error;
            return probe::OpResult::failure(probe::OpStatus::kInternal, stop_error);
        }
        return probe::OpResult::success();
    }

    probe::OpResult start_business(std::string& error) override {
        ++start_calls;
        if (on_start) {
            on_start();
        }
        if (!start_ok) {
            error = start_error;
            return probe::OpResult::failure(probe::OpStatus::kInternal, start_error);
        }
        return probe::OpResult::success();
    }

    int start_calls = 0;
    int stop_calls = 0;
    bool start_ok = true;
    bool stop_ok = true;
    std::string start_error = "capture open failed: boom";
    std::string stop_error = "spool stop failed";
    // 模拟动作耗时：测试里推进注入的 epoch/monotonic 时钟。
    std::function<void()> on_start;
    std::function<void()> on_stop;
};

std::int64_t monotonic_ms() {
    struct timespec now {};
    if (::clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return static_cast<std::int64_t>(now.tv_sec) * 1000 +
           static_cast<std::int64_t>(now.tv_nsec) / 1000000;
}

std::string current_boot_id() {
    std::ifstream input("/proc/sys/kernel/random/boot_id");
    if (!input) {
        return {};
    }
    std::string line;
    std::getline(input, line);
    return line;
}

std::string make_state_path() {
    static unsigned counter = 0;
    const auto path = std::filesystem::temp_directory_path() /
                      ("probe-business-state-" + std::to_string(::getpid()) + "-" +
                       std::to_string(counter++) + ".json");
    std::error_code ec;
    std::filesystem::remove(path, ec);
    return path.string();
}

struct Harness {
    Harness() : path(make_state_path()) { config.state_file = path; }
    ~Harness() { remove_state(); }

    probe::BusinessController& make(probe::BusinessControlOptions options = {}) {
        options.epoch_ms = [this]() { return clock.epoch; };
        options.monotonic_ms = [this]() { return clock.mono; };
        controller = std::make_unique<probe::BusinessController>(
            config, options, stats, logger, actions);
        return *controller;
    }

    void write_raw(const std::string& text) {
        std::ofstream output(path, std::ios::binary | std::ios::trunc);
        output << text;
    }

    void write(const std::string& state, std::int64_t updated_monotonic_ms,
               const std::string& reason = "test") {
        Json document;
        document["state"] = state;
        document["epoch"] = 3;
        document["pid"] = 4242;
        document["boot_id"] = current_boot_id();
        document["updated_monotonic_ms"] = updated_monotonic_ms;
        document["reason"] = reason;
        write_raw(document.dump());
    }

    void write_fresh(const std::string& state, const std::string& reason = "test") {
        write(state, monotonic_ms(), reason);
    }

    void write_stale(const std::string& state) {
        write(state, monotonic_ms() - static_cast<std::int64_t>(config.stale_ms) - 1000);
    }

    void remove_state() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }

    // 注入时钟：epoch 用于 since_ms/日志，mono 用于重试/恢复耗时。测试可分别推进，
    // 以验证重试不受系统时间跳变影响。
    struct FakeClock {
        std::int64_t epoch = 1000;
        std::int64_t mono = 1000;
    };

    std::string path;
    RecordingLogger logger;
    RecordingStats stats;
    FakeActions actions;
    FakeClock clock;
    probe::ConnectorStateConfig config;
    std::unique_ptr<probe::BusinessController> controller;
};

// 启动时没有 connector 状态文件：不得误停业务，正常启动。
void test_startup_without_state_file_starts_business() {
    Harness harness;
    harness.clock = Harness::FakeClock{1000, 1000};
    probe::BusinessController& controller = harness.make();
    controller.initialize();

    CHECK_EQ(harness.actions.start_calls, 1);
    CHECK_EQ(harness.actions.stop_calls, 0);
    const probe::BusinessStatus status = controller.status();
    CHECK_TRUE(status.state == probe::BusinessState::kRunning);
    CHECK_TRUE(status.capture_state == probe::CaptureRuntimeState::kRunning);
    CHECK_TRUE(status.control_enabled);
    CHECK_TRUE(status.reason.empty());
    CHECK_TRUE(status.last_error.empty());
    CHECK_EQ(status.since_ms, static_cast<std::int64_t>(1000));
    CHECK_EQ(harness.stats.published.state, probe::BusinessState::kRunning);
    CHECK_TRUE(controller.control_enabled());
    CHECK_EQ(controller.poll_interval_ms(), static_cast<std::uint32_t>(500));

    // 文件仍然缺失：unknown/unavailable 不驱动任何动作。
    harness.clock = Harness::FakeClock{1500, 1500};
    controller.poll();
    CHECK_EQ(harness.actions.start_calls, 1);
    CHECK_EQ(harness.actions.stop_calls, 0);
}

// 启动即 fresh C：以 stopped 启动，不创建 capture、不启动 spool。
void test_startup_fresh_c_starts_stopped() {
    Harness harness;
    harness.clock = Harness::FakeClock{2000, 2000};
    harness.write_fresh("C", "kafka down");
    probe::BusinessController& controller = harness.make();
    controller.initialize();

    CHECK_EQ(harness.actions.start_calls, 0);
    CHECK_EQ(harness.actions.stop_calls, 1);
    const probe::BusinessStatus status = controller.status();
    CHECK_TRUE(status.state == probe::BusinessState::kStopped);
    CHECK_TRUE(status.capture_state == probe::CaptureRuntimeState::kStopped);
    CHECK_EQ(status.reason, std::string("kafka_unavailable"));
    CHECK_EQ(status.since_ms, static_cast<std::int64_t>(2000));
    CHECK_TRUE(harness.logger.has("fresh connector C"));

    // 仍然 fresh C：已停止，不重复 stop（幂等）。
    harness.clock = Harness::FakeClock{2500, 2500};
    controller.poll();
    CHECK_EQ(harness.actions.stop_calls, 1);
}

// 启动 fresh A：正常启动。
void test_startup_fresh_a_starts_business() {
    Harness harness;
    harness.clock = Harness::FakeClock{3000, 3000};
    harness.write_fresh("A");
    probe::BusinessController& controller = harness.make();
    controller.initialize();

    CHECK_EQ(harness.actions.start_calls, 1);
    CHECK_EQ(harness.actions.stop_calls, 0);
    CHECK_TRUE(controller.status().state == probe::BusinessState::kRunning);
}

// stale/非法/未来时间的 C：一律不得停业务。
void test_startup_untrusted_c_does_not_stop() {
    {
        Harness harness;
        harness.write_stale("C");
        probe::BusinessController& controller = harness.make();
        controller.initialize();
        CHECK_EQ(harness.actions.start_calls, 1);
        CHECK_EQ(harness.actions.stop_calls, 0);
        CHECK_TRUE(controller.status().state == probe::BusinessState::kRunning);
    }
    {
        Harness harness;
        harness.write_raw("not-json");
        probe::BusinessController& controller = harness.make();
        controller.initialize();
        CHECK_EQ(harness.actions.start_calls, 1);
        CHECK_EQ(harness.actions.stop_calls, 0);
    }
    {
        Harness harness;
        harness.write("C", monotonic_ms() + 60000);
        probe::BusinessController& controller = harness.make();
        controller.initialize();
        CHECK_EQ(harness.actions.start_calls, 1);
        CHECK_EQ(harness.actions.stop_calls, 0);
    }
}

// control_business=false / connector_state.enabled=false：只观测，不动作。
void test_control_disabled_never_acts() {
    {
        Harness harness;
        harness.config.control_business = false;
        harness.write_fresh("C");
        probe::BusinessController& controller = harness.make();
        controller.initialize();
        CHECK_EQ(harness.actions.start_calls, 1);  // 正常启动
        CHECK_EQ(harness.actions.stop_calls, 0);
        CHECK_FALSE(controller.status().control_enabled);

        controller.poll();
        CHECK_EQ(harness.actions.stop_calls, 0);
        CHECK_TRUE(controller.status().state == probe::BusinessState::kRunning);
    }
    {
        Harness harness;
        harness.config.enabled = false;
        harness.write_fresh("C");
        probe::BusinessController& controller = harness.make();
        controller.initialize();
        CHECK_EQ(harness.actions.start_calls, 1);
        CHECK_EQ(harness.actions.stop_calls, 0);
        CHECK_FALSE(controller.status().control_enabled);
        controller.poll();
        CHECK_EQ(harness.actions.stop_calls, 0);
    }
}

// 运行中 fresh C：停一次；后续重复 C 不重复停。
void test_fresh_c_stops_running_business_once() {
    Harness harness;
    harness.clock = Harness::FakeClock{9000, 9000};
    probe::BusinessController& controller = harness.make();
    controller.initialize();
    CHECK_EQ(harness.actions.start_calls, 1);

    harness.clock = Harness::FakeClock{9500, 9500};
    harness.write_fresh("C");
    controller.poll();
    CHECK_EQ(harness.actions.stop_calls, 1);
    const probe::BusinessStatus status = controller.status();
    CHECK_TRUE(status.state == probe::BusinessState::kStopped);
    CHECK_TRUE(status.capture_state == probe::CaptureRuntimeState::kStopped);
    CHECK_EQ(status.reason, std::string("kafka_unavailable"));
    CHECK_EQ(status.since_ms, static_cast<std::int64_t>(9500));

    harness.clock = Harness::FakeClock{10000, 10000};
    harness.write_fresh("C");
    controller.poll();
    CHECK_EQ(harness.actions.stop_calls, 1);
}

// stopped + unknown/stale：保持 stopped；只有 fresh A 才恢复。恢复耗时用单调时钟。
void test_stopped_requires_fresh_a_to_resume() {
    Harness harness;
    harness.clock = Harness::FakeClock{11000, 11000};
    harness.write_fresh("C");
    probe::BusinessController& controller = harness.make();
    controller.initialize();
    CHECK_TRUE(controller.status().state == probe::BusinessState::kStopped);

    harness.clock = Harness::FakeClock{11500, 11500};
    harness.write_stale("A");
    controller.poll();
    CHECK_EQ(harness.actions.start_calls, 0);

    harness.write_raw("{broken");
    controller.poll();
    CHECK_EQ(harness.actions.start_calls, 0);

    harness.remove_state();
    controller.poll();
    CHECK_EQ(harness.actions.start_calls, 0);
    CHECK_TRUE(controller.status().state == probe::BusinessState::kStopped);

    harness.clock = Harness::FakeClock{13000, 13000};
    harness.write_fresh("A");
    controller.poll();
    CHECK_EQ(harness.actions.start_calls, 1);
    const probe::BusinessStatus status = controller.status();
    CHECK_TRUE(status.state == probe::BusinessState::kRunning);
    CHECK_TRUE(status.reason.empty());
    CHECK_TRUE(status.last_error.empty());
    CHECK_EQ(status.since_ms, static_cast<std::int64_t>(13000));
    CHECK_TRUE(harness.logger.has("recovered after 2000 ms"));
}

// capture open 失败：进入 starting + last_error，按 retry_interval 重试（单调时钟，
// 不受系统时间跳变影响）；重试期间 unknown/stale 不触发额外尝试，成功恢复后清空
// last_error，since_ms 反映动作完成时刻。
void test_start_failure_retries_and_recovers() {
    Harness harness;
    harness.clock = Harness::FakeClock{20000, 20000};
    harness.actions.start_ok = false;
    probe::BusinessControlOptions options;
    options.retry_interval_ms = 1000;
    probe::BusinessController& controller = harness.make(options);
    controller.initialize();
    CHECK_EQ(harness.actions.start_calls, 1);
    probe::BusinessStatus status = controller.status();
    CHECK_TRUE(status.state == probe::BusinessState::kStarting);
    CHECK_TRUE(status.capture_state == probe::CaptureRuntimeState::kStopped);
    CHECK_EQ(status.last_error, std::string("capture open failed: boom"));
    CHECK_EQ(status.since_ms, static_cast<std::int64_t>(20000));

    harness.write_fresh("A");
    // epoch 大幅跳变、单调时钟未到重试点：不得重试（重试计时用 monotonic）。
    harness.clock = Harness::FakeClock{120000, 20500};
    controller.poll();
    CHECK_EQ(harness.actions.start_calls, 1);
    // 失败重试不刷新 since_ms。
    CHECK_EQ(controller.status().since_ms, static_cast<std::int64_t>(20000));

    // 到达单调重试点，仍失败；下一次重试点按动作完成后的单调时间计算。
    harness.clock = Harness::FakeClock{120000, 21000};
    controller.poll();
    CHECK_EQ(harness.actions.start_calls, 2);
    CHECK_TRUE(controller.status().state == probe::BusinessState::kStarting);

    harness.actions.start_ok = true;
    harness.clock = Harness::FakeClock{121000, 22000};
    controller.poll();
    CHECK_EQ(harness.actions.start_calls, 3);
    status = controller.status();
    CHECK_TRUE(status.state == probe::BusinessState::kRunning);
    CHECK_TRUE(status.capture_state == probe::CaptureRuntimeState::kRunning);
    CHECK_TRUE(status.last_error.empty());
    // since_ms 用动作完成后的 epoch（不是 poll 入口的 epoch）。
    CHECK_EQ(status.since_ms, static_cast<std::int64_t>(121000));
}

// starting 期间 fresh C：立即停止（恢复被 Kafka 故障打断）。
void test_fresh_c_during_starting_stops() {
    Harness harness;
    harness.clock = Harness::FakeClock{30000, 30000};
    harness.actions.start_ok = false;
    probe::BusinessController& controller = harness.make();
    controller.initialize();
    CHECK_TRUE(controller.status().state == probe::BusinessState::kStarting);

    harness.clock = Harness::FakeClock{30500, 30500};
    harness.write_fresh("C");
    controller.poll();
    CHECK_EQ(harness.actions.stop_calls, 1);
    CHECK_TRUE(controller.status().state == probe::BusinessState::kStopped);
    CHECK_EQ(controller.status().since_ms, static_cast<std::int64_t>(30500));
}

// 停止动作异常仍必须落到 stopped，并把原因放进 last_error。
void test_stop_failure_reports_error_but_stays_stopped() {
    Harness harness;
    harness.clock = Harness::FakeClock{40000, 40000};
    harness.actions.stop_ok = false;
    probe::BusinessController& controller = harness.make();
    controller.initialize();
    CHECK_TRUE(controller.status().state == probe::BusinessState::kRunning);

    harness.clock = Harness::FakeClock{40500, 40500};
    harness.write_fresh("C");
    controller.poll();
    const probe::BusinessStatus status = controller.status();
    CHECK_TRUE(status.state == probe::BusinessState::kStopped);
    CHECK_EQ(status.reason, std::string("kafka_unavailable"));
    CHECK_EQ(status.last_error, std::string("spool stop failed"));
}

// 动作耗时：since_ms 与恢复耗时都以“动作完成时刻”为准（P2-2），恢复耗时用单调时钟。
void test_action_completion_time_drives_since_and_recovery() {
    Harness harness;
    harness.clock = Harness::FakeClock{1000, 1000};
    harness.actions.on_start = [&harness]() {
        harness.clock.epoch += 700;
        harness.clock.mono += 700;
    };
    probe::BusinessController& controller = harness.make();
    controller.initialize();
    CHECK_EQ(controller.status().since_ms, static_cast<std::int64_t>(1700));
    CHECK_TRUE(controller.status().state == probe::BusinessState::kRunning);

    harness.clock = Harness::FakeClock{2000, 2000};
    harness.actions.on_stop = [&harness]() {
        harness.clock.epoch += 700;
        harness.clock.mono += 700;
    };
    harness.write_fresh("C");
    controller.poll();
    CHECK_EQ(controller.status().since_ms, static_cast<std::int64_t>(2700));
    CHECK_TRUE(controller.status().state == probe::BusinessState::kStopped);

    harness.clock = Harness::FakeClock{3000, 3000};
    harness.write_fresh("A");
    controller.poll();
    CHECK_EQ(controller.status().since_ms, static_cast<std::int64_t>(3700));
    CHECK_TRUE(controller.status().state == probe::BusinessState::kRunning);
    // stopped 完成于单调 2700，start 完成于单调 3700。
    CHECK_TRUE(harness.logger.has("recovered after 1000 ms"));
}

// 状态每次变化/失败更新都会发布给 IStats（API 读快照即可看到）。
void test_status_published_to_stats() {
    Harness harness;
    harness.clock = Harness::FakeClock{50000, 50000};
    probe::BusinessController& controller = harness.make();
    controller.initialize();
    CHECK_TRUE(harness.stats.publish_count >= 2);  // starting + running
    CHECK_TRUE(harness.stats.published.state == probe::BusinessState::kRunning);

    harness.clock = Harness::FakeClock{50500, 50500};
    harness.write_fresh("C");
    controller.poll();
    CHECK_TRUE(harness.stats.published.state == probe::BusinessState::kStopped);
    CHECK_EQ(harness.stats.published.reason, std::string("kafka_unavailable"));
    const probe::StatsSnapshot snapshot = harness.stats.snapshot();
    CHECK_TRUE(snapshot.business.state == probe::BusinessState::kStopped);
    CHECK_TRUE(snapshot.business.capture_state == probe::CaptureRuntimeState::kStopped);
    CHECK_EQ(snapshot.business.since_ms, static_cast<std::int64_t>(50500));
}

}  // namespace

int main() {
    test_startup_without_state_file_starts_business();
    test_startup_fresh_c_starts_stopped();
    test_startup_fresh_a_starts_business();
    test_startup_untrusted_c_does_not_stop();
    test_control_disabled_never_acts();
    test_fresh_c_stops_running_business_once();
    test_stopped_requires_fresh_a_to_resume();
    test_start_failure_retries_and_recovers();
    test_fresh_c_during_starting_stops();
    test_stop_failure_reports_error_but_stays_stopped();
    test_action_completion_time_drives_since_and_recovery();
    test_status_published_to_stats();

    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("business: all checks passed\n");
    return 0;
}
