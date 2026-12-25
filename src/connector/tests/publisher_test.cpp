// KafkaPublisher 重试/退避/丢弃/排空测试（进程内 mock Kafka）。

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

#include "audit.hpp"
#include "event_queue.hpp"
#include "inputs.hpp"
#include "probe/connector/envelope.hpp"
#include "probe/connector/producer.hpp"
#include "probe/connector/status.hpp"
#include "test_support.hpp"

namespace {

using probe::connector::ConnectorMetrics;
using probe::connector::ControlState;
using probe::connector::EgressStateMachine;
using probe::connector::IEgressListener;
using probe::connector::IStatusPublisher;
using probe::connector::MemoryKafkaProducer;
using probe::connector::ProbeConfig;
using probe::connector::RetryConfig;
using probe::connector::StaticKafkaProbe;
using probe::connector::StatusSnapshot;
using probe::connector::internal::AuditLog;
using probe::connector::internal::EventQueue;
using probe::connector::internal::KafkaPublisher;
using probe::connector::internal::QueuedEvent;

ProbeConfig make_probe_config() {
    ProbeConfig config;
    config.interval_ms = 1000;
    config.failure_threshold = 1;
    config.failure_window_ms = 300000;
    config.recovery_successes = 3;
    config.recovery_stable_ms = 0;
    return config;
}

class RecordingStatusPublisher final : public IStatusPublisher {
public:
    void publish(const StatusSnapshot&) override {}
};

class RecordingListener final : public IEgressListener {
public:
    void on_kafka_unavailable(const std::string&) override {}
    void on_kafka_available(const std::string&) override {}
};

QueuedEvent make_event(const std::string& topic, const std::string& key,
                       const std::string& event_type) {
    QueuedEvent event;
    event.topic = topic;
    event.key = key;
    event.value = R"({"probe_id":"probe-test","payload":null,"raw":{"x":1}})";
    event.event_type = event_type;
    return event;
}

struct Fixture {
    // 成员按声明顺序初始化（logger/metrics/... 用默认成员初值），避免 -Wreorder。
    explicit Fixture(RetryConfig retry_config = RetryConfig{2, 5, 20})
        : probe_config(make_probe_config()),
          machine(probe_config, 1000, 1, "boot", probe, status_publisher, listener, metrics,
                  logger),
          audit(logger),
          queue(8),
          retry(retry_config),
          publisher(queue, producer, machine, metrics, last_error, audit, retry, logger) {}

    connector_test::NullLogger logger;
    ConnectorMetrics metrics;
    RecordingStatusPublisher status_publisher;
    RecordingListener listener;
    StaticKafkaProbe probe{true};
    ProbeConfig probe_config;
    EgressStateMachine machine;
    AuditLog audit;
    EventQueue queue;
    RetryConfig retry;
    MemoryKafkaProducer producer{4};
    probe::connector::LastError last_error;
    KafkaPublisher publisher;
};

void test_retry_then_success() {
    Fixture fixture;
    fixture.machine.handle_probe_result(true, "", 1000);  // A
    CT_CHECK_TRUE(fixture.queue.try_push(
        make_event(probe::connector::kZeekTopic, "1:a", "zeek.conn")));
    CT_CHECK_TRUE(fixture.queue.try_push(
        make_event(probe::connector::kSuricataAlertTopic, "1:b", "suricata.alert")));
    fixture.producer.fail_next(1);

    fixture.publisher.start();
    CT_CHECK_TRUE(connector_test::wait_until(
        [&fixture]() {
            return fixture.metrics.published.load() == 2;
        },
        std::chrono::milliseconds(3000)));
    fixture.publisher.stop_and_drain(std::chrono::milliseconds(200));

    CT_CHECK_EQ(fixture.metrics.published.load(), static_cast<std::uint64_t>(2));
    CT_CHECK_EQ(fixture.metrics.published_zeek.load(), static_cast<std::uint64_t>(1));
    CT_CHECK_EQ(fixture.metrics.published_suricata.load(), static_cast<std::uint64_t>(1));
    CT_CHECK_TRUE(fixture.metrics.publish_retries.load() >= 1);
    CT_CHECK_EQ(fixture.metrics.dropped_retry_exhausted.load(),
                static_cast<std::uint64_t>(0));
    const auto records = fixture.producer.records();
    CT_CHECK_EQ(records.size(), static_cast<std::size_t>(2));
    bool saw_zeek = false;
    bool saw_suricata = false;
    for (const auto& record : records) {
        if (record.topic == probe::connector::kZeekTopic) {
            saw_zeek = true;
            CT_CHECK_EQ(record.key, std::string("1:a"));
        }
        if (record.topic == probe::connector::kSuricataAlertTopic) {
            saw_suricata = true;
            CT_CHECK_EQ(record.key, std::string("1:b"));
        }
    }
    CT_CHECK_TRUE(saw_zeek);
    CT_CHECK_TRUE(saw_suricata);
    CT_CHECK_TRUE(fixture.last_error.message().empty());
}

void test_retry_exhaustion_drops_and_reports() {
    Fixture fixture;
    fixture.machine.handle_probe_result(true, "", 1000);  // A
    CT_CHECK_TRUE(fixture.queue.try_push(
        make_event(probe::connector::kZeekTopic, "1:c", "zeek.conn")));
    fixture.producer.fail_next(100);

    fixture.publisher.start();
    CT_CHECK_TRUE(connector_test::wait_until(
        [&fixture]() {
            return fixture.metrics.dropped_retry_exhausted.load() == 1;
        },
        std::chrono::milliseconds(3000)));
    fixture.publisher.stop_and_drain(std::chrono::milliseconds(100));

    CT_CHECK_EQ(fixture.metrics.published.load(), static_cast<std::uint64_t>(0));
    CT_CHECK_TRUE(fixture.metrics.publish_failures.load() >= 1);
    CT_CHECK_TRUE(fixture.metrics.publish_attempts.load() >= 2);
    CT_CHECK_TRUE(!fixture.last_error.message().empty());
}

void test_c_state_drops_without_publish() {
    Fixture fixture;
    CT_CHECK_EQ(static_cast<int>(fixture.machine.state()),
                static_cast<int>(ControlState::kC));
    CT_CHECK_TRUE(fixture.queue.try_push(
        make_event(probe::connector::kZeekTopic, "1:d", "zeek.conn")));

    fixture.publisher.start();
    CT_CHECK_TRUE(connector_test::wait_until(
        [&fixture]() {
            return fixture.metrics.dropped_c_state.load() == 1;
        },
        std::chrono::milliseconds(3000)));
    fixture.publisher.stop_and_drain(std::chrono::milliseconds(100));

    CT_CHECK_EQ(fixture.metrics.published.load(), static_cast<std::uint64_t>(0));
    CT_CHECK_EQ(fixture.producer.record_count(), static_cast<std::size_t>(0));
}

void test_shutdown_deadline_counts_drop() {
    // 退避窗口远大于测试轮询间隔，保证 stop 请求一定落在重试过程中，
    // 从而稳定命中“已取出记录在停机 deadline 后被丢弃”的分支。
    Fixture fixture(RetryConfig{2, 500, 500});
    fixture.machine.handle_probe_result(true, "", 1000);  // A
    CT_CHECK_TRUE(fixture.queue.try_push(
        make_event(probe::connector::kZeekTopic, "1:e", "zeek.conn")));
    fixture.producer.fail_next(100000);

    fixture.publisher.start();
    CT_CHECK_TRUE(connector_test::wait_until(
        [&fixture]() {
            return fixture.metrics.publish_attempts.load() >= 1;
        },
        std::chrono::milliseconds(3000)));
    fixture.publisher.stop_and_drain(std::chrono::milliseconds(0));

    CT_CHECK_EQ(fixture.metrics.published.load(), static_cast<std::uint64_t>(0));
    CT_CHECK_EQ(fixture.metrics.dropped_shutdown.load(), static_cast<std::uint64_t>(1));
}

}  // namespace

int main() {
    test_retry_then_success();
    test_retry_exhaustion_drops_and_reports();
    test_c_state_drops_without_publish();
    test_shutdown_deadline_counts_drop();
    return connector_test::finish("connector_publisher_test");
}
