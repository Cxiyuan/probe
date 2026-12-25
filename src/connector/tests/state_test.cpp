// SPK-04 A/C 状态机、状态发布失败策略、有界队列与 ingest 失败语义测试。

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "audit.hpp"
#include "event_queue.hpp"
#include "ingest.hpp"
#include "probe/connector/envelope.hpp"
#include "probe/connector/producer.hpp"
#include "probe/connector/status.hpp"
#include "probe/connector/ulid.hpp"
#include "test_support.hpp"

namespace {

using probe::connector::ConnectorMetrics;
using probe::connector::ControlState;
using probe::connector::ControlUdsServer;
using probe::connector::EgressStateMachine;
using probe::connector::EnvelopeBuilder;
using probe::connector::EnvelopeContext;
using probe::connector::IEgressListener;
using probe::connector::IStatusPublisher;
using probe::connector::ProbeConfig;
using probe::connector::StateFileWriter;
using probe::connector::StaticKafkaProbe;
using probe::connector::StatusPublisher;
using probe::connector::StatusSnapshot;
using probe::connector::UlidGenerator;
using probe::connector::internal::AuditLog;
using probe::connector::internal::EventIngestor;
using probe::connector::internal::EventQueue;
using probe::connector::internal::IngestResult;
using probe::connector::internal::QueuedEvent;

ProbeConfig make_probe_config(std::uint32_t failure_threshold = 3,
                              std::uint32_t recovery_successes = 3,
                              std::uint32_t recovery_stable_ms = 30000) {
    ProbeConfig config;
    config.interval_ms = 1000;
    config.failure_threshold = failure_threshold;
    config.failure_window_ms = 300000;
    config.recovery_successes = recovery_successes;
    config.recovery_stable_ms = recovery_stable_ms;
    return config;
}

EnvelopeContext make_context(UlidGenerator& generator) {
    EnvelopeContext context;
    context.probe_id = "probe-test";
    context.id_generator = &generator;
    context.mapper = nullptr;
    return context;
}

struct EventLog {
    std::vector<std::string> entries;
};

class RecordingPublisher final : public IStatusPublisher {
public:
    explicit RecordingPublisher(EventLog& log) : log_(log) {}
    void publish(const StatusSnapshot& snapshot) override {
        log_.entries.push_back(std::string("publish:") +
                               probe::connector::control_state_name(snapshot.state));
    }

private:
    EventLog& log_;
};

class RecordingListener final : public IEgressListener {
public:
    explicit RecordingListener(EventLog& log) : log_(log) {}
    void on_kafka_unavailable(const std::string&) override {
        log_.entries.push_back("listener:C");
    }
    void on_kafka_available(const std::string&) override {
        log_.entries.push_back("listener:A");
    }

private:
    EventLog& log_;
};

struct MachineFixture {
    MachineFixture()
        : config(make_probe_config()),
          machine(config, 1000, 42, "boot-id", probe, publisher, listener, metrics, logger) {}

    connector_test::NullLogger logger;
    ConnectorMetrics metrics;
    EventLog log;
    RecordingPublisher publisher{log};
    RecordingListener listener{log};
    StaticKafkaProbe probe{true};
    ProbeConfig config;
    EgressStateMachine machine;
};

void test_initial_state_is_c() {
    MachineFixture fixture;
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kC));
    CT_CHECK_FALSE(fixture.machine.accepting_data());
    const StatusSnapshot snapshot = fixture.machine.snapshot();
    CT_CHECK_TRUE(snapshot.starting);
    CT_CHECK_EQ(snapshot.reason, std::string("startup_probe_pending"));
    CT_CHECK_EQ(snapshot.epoch, static_cast<std::uint64_t>(42));
}

void test_startup_success_then_failure_to_c() {
    MachineFixture fixture;
    fixture.machine.handle_probe_result(true, "", 1000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kA));
    CT_CHECK_TRUE(fixture.machine.accepting_data());
    CT_CHECK_FALSE(fixture.machine.snapshot().starting);
    CT_CHECK_EQ(fixture.machine.snapshot().reason, std::string("startup_probe_ok"));
    CT_CHECK_EQ(fixture.log.entries.size(), static_cast<std::size_t>(2));
    CT_CHECK_EQ(fixture.log.entries[0], std::string("publish:A"));
    CT_CHECK_EQ(fixture.log.entries[1], std::string("listener:A"));

    fixture.machine.handle_probe_result(false, "probe failed", 2000);
    fixture.machine.handle_probe_result(false, "probe failed", 3000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kA));

    fixture.machine.handle_probe_result(false, "probe failed", 4000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kC));
    CT_CHECK_FALSE(fixture.machine.accepting_data());
    CT_CHECK_EQ(fixture.log.entries[fixture.log.entries.size() - 2],
                std::string("publish:C"));
    CT_CHECK_EQ(fixture.log.entries.back(), std::string("listener:C"));
    CT_CHECK_TRUE(fixture.machine.snapshot().reason.find("kafka_unavailable") !=
                  std::string::npos);
}

void test_recovery_requires_successes_and_stable_window() {
    MachineFixture fixture;
    fixture.machine.handle_probe_result(true, "", 1000);  // A
    fixture.machine.handle_probe_result(false, "down", 2000);
    fixture.machine.handle_probe_result(false, "down", 3000);
    fixture.machine.handle_probe_result(false, "down", 4000);  // C

    fixture.machine.handle_probe_result(true, "", 5000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kC));
    fixture.machine.handle_probe_result(true, "", 6000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kC));
    // 次数达到但稳定窗口未满（5000 + 30000）。
    fixture.machine.handle_probe_result(true, "", 34000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kC));
    CT_CHECK_FALSE(fixture.machine.accepting_data());

    fixture.machine.handle_probe_result(true, "", 35000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kA));
    CT_CHECK_TRUE(fixture.machine.accepting_data());
    CT_CHECK_EQ(fixture.log.entries[fixture.log.entries.size() - 2],
                std::string("publish:A"));
    CT_CHECK_EQ(fixture.log.entries.back(), std::string("listener:A"));
    CT_CHECK_EQ(fixture.machine.snapshot().reason, std::string("kafka_recovered"));
}

void test_startup_failure_requires_full_recovery() {
    MachineFixture fixture;
    fixture.machine.handle_probe_result(false, "startup down", 1000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kC));
    CT_CHECK_FALSE(fixture.machine.snapshot().starting);
    CT_CHECK_TRUE(fixture.machine.snapshot().reason.find("startup_probe_failed") !=
                  std::string::npos);
    CT_CHECK_TRUE(fixture.log.entries.empty());

    fixture.machine.handle_probe_result(true, "", 2000);
    fixture.machine.handle_probe_result(true, "", 3000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kC));
    fixture.machine.handle_probe_result(true, "", 32000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kA));
}

void test_start_publishes_initial_c() {
    MachineFixture fixture;
    fixture.machine.start();
    CT_CHECK_TRUE(connector_test::wait_until(
        [&fixture]() {
            return fixture.machine.state() == ControlState::kA;
        },
        std::chrono::milliseconds(2000)));
    fixture.machine.stop();
    CT_CHECK_FALSE(fixture.log.entries.empty());
    CT_CHECK_EQ(fixture.log.entries.front(), std::string("publish:C"));
}

void test_mark_stopping_and_heartbeat() {
    MachineFixture fixture;
    fixture.machine.handle_probe_result(true, "", 1000);
    fixture.machine.mark_stopping();
    CT_CHECK_TRUE(fixture.machine.snapshot().stopping);
    fixture.machine.heartbeat(7777);
    CT_CHECK_EQ(fixture.machine.snapshot().updated_monotonic_ms,
                static_cast<std::uint64_t>(7777));
    CT_CHECK_EQ(fixture.log.entries.back(), std::string("publish:A"));
}

void test_event_queue_bounds() {
    EventQueue queue(2);
    QueuedEvent event{"probe.zeek.v1", "k", "{}", "zeek.conn"};
    CT_CHECK_TRUE(queue.try_push(event));
    CT_CHECK_TRUE(queue.try_push(event));
    CT_CHECK_FALSE(queue.try_push(event));
    CT_CHECK_EQ(queue.size(), static_cast<std::size_t>(2));
    CT_CHECK_EQ(queue.drain(), static_cast<std::size_t>(2));
    CT_CHECK_TRUE(queue.empty());

    QueuedEvent popped;
    queue.close();
    CT_CHECK_FALSE(queue.wait_pop(popped, std::chrono::milliseconds(10)));
}

struct IngestFixture {
    explicit IngestFixture(std::size_t capacity)
        : probe_config(make_probe_config(1)),
          machine(probe_config, 1000, 1, "boot", probe, publisher, listener, metrics, logger),
          builder(make_context(generator)),
          audit(logger),
          queue(capacity),
          ingestor(builder, queue, machine, metrics, audit) {
        generator.seed_for_test(11);
    }

    connector_test::NullLogger logger;
    ConnectorMetrics metrics;
    EventLog log;
    RecordingPublisher publisher{log};
    RecordingListener listener{log};
    StaticKafkaProbe probe{true};
    ProbeConfig probe_config;
    EgressStateMachine machine;
    UlidGenerator generator;
    EnvelopeBuilder builder;
    AuditLog audit;
    EventQueue queue;
    EventIngestor ingestor;
};

void test_ingest_c_state_and_backpressure() {
    IngestFixture fixture(1);

    // 初始 C：数据面必须拒绝且不缓存。
    CT_CHECK_EQ(static_cast<int>(
                    fixture.ingestor.ingest_zeek("conn", R"({"ts":1.0,"uid":"C1"})")),
                static_cast<int>(IngestResult::kUnavailable));
    CT_CHECK_EQ(static_cast<int>(
                    fixture.ingestor.ingest_eve_line(R"({"event_type":"alert"})")),
                static_cast<int>(IngestResult::kUnavailable));
    CT_CHECK_EQ(fixture.metrics.eve_rejected_c_state.load(), static_cast<std::uint64_t>(1));
    // Zeek 的 C 拒绝同样要计数（health.drops.zeek_rejected_c_state 依赖它）。
    CT_CHECK_EQ(fixture.metrics.zeek_rejected_c_state.load(), static_cast<std::uint64_t>(1));

    fixture.machine.handle_probe_result(true, "", 1000);  // A
    CT_CHECK_TRUE(fixture.machine.accepting_data());

    CT_CHECK_EQ(static_cast<int>(
                    fixture.ingestor.ingest_zeek("conn", R"({"ts":1.0,"uid":"C1"})")),
                static_cast<int>(IngestResult::kAccepted));
    CT_CHECK_EQ(static_cast<int>(
                    fixture.ingestor.ingest_zeek("conn", R"({"ts":2.0,"uid":"C2"})")),
                static_cast<int>(IngestResult::kBackpressure));
    CT_CHECK_EQ(fixture.metrics.zeek_backpressure.load(), static_cast<std::uint64_t>(1));
    CT_CHECK_EQ(fixture.metrics.zeek_frames_accepted.load(), static_cast<std::uint64_t>(1));

    // 缺 ts 不得伪造 observed_at：审计丢弃，不占用队列。
    CT_CHECK_EQ(static_cast<int>(
                    fixture.ingestor.ingest_zeek("conn", R"({"uid":"C-missing-ts"})")),
                static_cast<int>(IngestResult::kDropped));
    CT_CHECK_EQ(fixture.metrics.zeek_invalid_timestamp.load(),
                static_cast<std::uint64_t>(1));

    // 未登记/排除 stream 丢弃但不影响队列。
    CT_CHECK_EQ(static_cast<int>(
                    fixture.ingestor.ingest_zeek("weird", R"({"ts":1.0})")),
                static_cast<int>(IngestResult::kDropped));
    CT_CHECK_EQ(static_cast<int>(
                    fixture.ingestor.ingest_zeek("notice", R"({"ts":1.0})")),
                static_cast<int>(IngestResult::kDropped));
    CT_CHECK_EQ(fixture.metrics.zeek_unknown_stream.load(), static_cast<std::uint64_t>(1));
    CT_CHECK_EQ(fixture.metrics.zeek_excluded_stream.load(), static_cast<std::uint64_t>(1));

    // 队列里的那条记录是合法 envelope。
    QueuedEvent queued;
    CT_CHECK_TRUE(fixture.queue.wait_pop(queued, std::chrono::milliseconds(100)));
    CT_CHECK_EQ(queued.topic, std::string("probe.zeek.v1"));
    CT_CHECK_EQ(queued.event_type, std::string("zeek.conn"));

    // A -> C 后 ingest 立即返回 unavailable，不写缓存。
    fixture.machine.handle_probe_result(false, "kafka down", 2000);
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kC));
    CT_CHECK_EQ(static_cast<int>(
                    fixture.ingestor.ingest_zeek("conn", R"({"ts":3.0,"uid":"C3"})")),
                static_cast<int>(IngestResult::kUnavailable));
    CT_CHECK_EQ(fixture.metrics.zeek_rejected_c_state.load(), static_cast<std::uint64_t>(2));
}

void test_ingest_eve_filtering_and_backpressure() {
    IngestFixture fixture(1);
    fixture.machine.handle_probe_result(true, "", 1000);  // A

    CT_CHECK_EQ(static_cast<int>(fixture.ingestor.ingest_eve_line(
                    R"({"timestamp":"2026-12-25T12:34:56.789Z","event_type":"alert"})")),
                static_cast<int>(IngestResult::kAccepted));
    CT_CHECK_EQ(fixture.metrics.eve_alerts_accepted.load(), static_cast<std::uint64_t>(1));

    CT_CHECK_EQ(static_cast<int>(fixture.ingestor.ingest_eve_line(
                    R"({"timestamp":"2026-12-25T12:34:56.789Z","event_type":"alert"})")),
                static_cast<int>(IngestResult::kBackpressure));
    CT_CHECK_EQ(fixture.metrics.eve_backpressure.load(), static_cast<std::uint64_t>(1));

    CT_CHECK_EQ(static_cast<int>(
                    fixture.ingestor.ingest_eve_line(R"({"event_type":"dns"})")),
                static_cast<int>(IngestResult::kDropped));
    CT_CHECK_EQ(fixture.metrics.eve_non_alert.load(), static_cast<std::uint64_t>(1));

    CT_CHECK_EQ(static_cast<int>(fixture.ingestor.ingest_eve_line("not-json")),
                static_cast<int>(IngestResult::kDropped));
    CT_CHECK_EQ(fixture.metrics.eve_invalid_json.load(), static_cast<std::uint64_t>(1));

    // alert 缺 timestamp：审计丢弃，不伪造 observed_at。
    CT_CHECK_EQ(static_cast<int>(fixture.ingestor.ingest_eve_line(
                    R"({"event_type":"alert","community_id":"1:no-ts"})")),
                static_cast<int>(IngestResult::kDropped));
    CT_CHECK_EQ(fixture.metrics.eve_invalid_timestamp.load(),
                static_cast<std::uint64_t>(1));
}

int connect_control_socket(const std::string& path) {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) {
        ::close(fd);
        return -1;
    }
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        ::close(fd);
        return -1;
    }
    timeval timeout{};
    timeout.tv_sec = 1;
    timeout.tv_usec = 0;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    return fd;
}

std::string read_control_line(int fd) {
    std::string line;
    char buffer[256];
    for (;;) {
        const ssize_t count = ::read(fd, buffer, sizeof(buffer));
        if (count > 0) {
            line.append(buffer, static_cast<std::size_t>(count));
            if (line.find('\n') != std::string::npos) {
                break;
            }
            continue;
        }
        if (count < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    return line;
}

void test_status_publish_broadcasts_when_state_file_fails() {
    // 故障注入：状态文件目录不存在 -> 原子写失败。明确策略是“计数 + error 日志、
    // 仍广播控制 UDS、下一次心跳重试”，不能因为持久副本失败而阻断实时状态。
    connector_test::TempDir dir;
    CT_CHECK_TRUE(dir.valid());
    if (!dir.valid()) {
        return;
    }

    connector_test::NullLogger logger;
    ConnectorMetrics metrics;
    ControlUdsServer control(dir.child("control.sock"), metrics, logger);
    std::string error;
    CT_CHECK_TRUE(control.start(error));

    const std::string missing_state = dir.child("missing-dir/connector-state.json");
    StateFileWriter writer(missing_state);
    StatusPublisher publisher(writer, control, metrics, logger);

    const int client = connect_control_socket(dir.child("control.sock"));
    CT_CHECK_TRUE(client >= 0);
    if (client < 0) {
        control.stop();
        return;
    }

    StatusSnapshot snapshot;
    snapshot.state = ControlState::kC;
    snapshot.epoch = 7;
    snapshot.pid = 4242;
    snapshot.boot_id = "boot";
    snapshot.updated_monotonic_ms = 1;
    snapshot.reason = "kafka_unavailable";
    publisher.publish(snapshot);

    const std::string line = read_control_line(client);
    ::close(client);
    control.stop();

    CT_CHECK_FALSE(line.empty());
    const nlohmann::json parsed = nlohmann::json::parse(line, nullptr, false);
    CT_CHECK_TRUE(parsed.is_object());
    CT_CHECK_EQ(parsed.value("state", std::string()), std::string("C"));
    CT_CHECK_EQ(metrics.state_file_errors.load(), static_cast<std::uint64_t>(1));
    CT_CHECK_FALSE(std::filesystem::exists(missing_state));
}

}  // namespace

int main() {
    test_initial_state_is_c();
    test_startup_success_then_failure_to_c();
    test_recovery_requires_successes_and_stable_window();
    test_startup_failure_requires_full_recovery();
    test_start_publishes_initial_c();
    test_mark_stopping_and_heartbeat();
    test_event_queue_bounds();
    test_ingest_c_state_and_backpressure();
    test_ingest_eve_filtering_and_backpressure();
    test_status_publish_broadcasts_when_state_file_fails();
    return connector_test::finish("connector_state_test");
}
