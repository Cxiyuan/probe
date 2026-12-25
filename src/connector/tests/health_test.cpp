// BFF 健康契约 JSON 测试：状态/计数/backlog/丢弃/脱敏 last_error，且不泄漏 payload。

#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

#include "probe/connector/envelope.hpp"
#include "probe/connector/health.hpp"
#include "test_support.hpp"

namespace {

using nlohmann::json;
using probe::connector::ConnectorConfig;
using probe::connector::ConnectorMetrics;
using probe::connector::ControlState;
using probe::connector::HealthInputs;
using probe::connector::StatusSnapshot;

void test_health_json_contract() {
    ConnectorConfig config;
    config.probe_id = "probe-h";
    config.kafka.bootstrap_servers = "mock://local";

    ConnectorMetrics metrics;
    metrics.zeek_frames_received.store(5);
    metrics.zeek_frames_accepted.store(4);
    metrics.zeek_invalid_timestamp.store(2);
    metrics.eve_rejected_c_state.store(1);
    metrics.eve_invalid_timestamp.store(3);
    metrics.queue_depth.store(2);
    metrics.queue_high_water.store(7);
    metrics.queue_capacity.store(10);
    metrics.published.store(3);
    metrics.dropped_c_state.store(2);
    metrics.dropped_retry_exhausted.store(1);
    metrics.dropped_shutdown.store(1);
    metrics.state_changes.store(2);

    StatusSnapshot status;
    status.state = ControlState::kC;
    status.epoch = 99;
    status.pid = 123;
    status.boot_id = "boot-id";
    status.updated_monotonic_ms = 1000;
    status.reason = "kafka_unavailable: bad\nline";
    status.starting = false;
    status.stopping = true;
    status.consecutive_failures = 6;
    status.consecutive_successes = 0;
    status.failure_threshold = 6;
    status.last_probe_monotonic_ms = 900;

    HealthInputs inputs;
    inputs.config = &config;
    inputs.metrics = &metrics;
    inputs.status = status;
    inputs.last_error = "publish failed:\nboom";
    inputs.producer_kind = "ndjson";
    inputs.uptime_ms = 1234;

    const json health = json::parse(probe::connector::build_health_json(inputs));
    CT_CHECK_EQ(health.value("state", std::string()), std::string("C"));
    CT_CHECK_EQ(health.value("epoch", std::uint64_t(0)), static_cast<std::uint64_t>(99));
    CT_CHECK_EQ(health.value("pid", std::int64_t(0)), static_cast<std::int64_t>(123));
    CT_CHECK_EQ(health.value("uptime_ms", std::uint64_t(0)),
                static_cast<std::uint64_t>(1234));
    CT_CHECK_EQ(health.value("probe_id", std::string()), std::string("probe-h"));

    const json& kafka = health["kafka"];
    CT_CHECK_EQ(kafka.value("mode", std::string()), std::string("mock"));
    CT_CHECK_EQ(kafka.value("producer", std::string()), std::string("ndjson"));
    CT_CHECK_TRUE(kafka["topics"].is_array());
    CT_CHECK_EQ(kafka["topics"].size(), static_cast<std::size_t>(2));

    const json& nested = health["status"];
    CT_CHECK_EQ(nested.value("boot_id", std::string()), std::string("boot-id"));
    CT_CHECK_TRUE(nested["stopping"].get<bool>());
    CT_CHECK_EQ(nested["consecutive_failures"].get<std::uint32_t>(),
                static_cast<std::uint32_t>(6));
    CT_CHECK_TRUE(nested.value("reason", std::string()).find('\n') == std::string::npos);

    CT_CHECK_EQ(health["queue"].value("depth", std::uint64_t(0)),
                static_cast<std::uint64_t>(2));
    CT_CHECK_EQ(health["queue"].value("capacity", std::uint64_t(0)),
                static_cast<std::uint64_t>(10));
    CT_CHECK_EQ(health["drops"].value("c_state", std::uint64_t(0)),
                static_cast<std::uint64_t>(2));
    CT_CHECK_EQ(health["drops"].value("retry_exhausted", std::uint64_t(0)),
                static_cast<std::uint64_t>(1));
    CT_CHECK_EQ(health["drops"].value("shutdown", std::uint64_t(0)),
                static_cast<std::uint64_t>(1));
    CT_CHECK_EQ(health["inputs"]["zeek"].value("frames_received", std::uint64_t(0)),
                static_cast<std::uint64_t>(5));
    CT_CHECK_EQ(health["inputs"]["zeek"].value("invalid_timestamp", std::uint64_t(0)),
                static_cast<std::uint64_t>(2));
    CT_CHECK_EQ(health["inputs"]["suricata"].value("rejected_c_state", std::uint64_t(0)),
                static_cast<std::uint64_t>(1));
    CT_CHECK_EQ(health["inputs"]["suricata"].value("invalid_timestamp", std::uint64_t(0)),
                static_cast<std::uint64_t>(3));
    CT_CHECK_FALSE(health["inputs"]["zeek"].contains("timestamp_fallback"));
    CT_CHECK_FALSE(health["inputs"]["suricata"].contains("timestamp_fallback"));
    CT_CHECK_EQ(health["output"].value("published", std::uint64_t(0)),
                static_cast<std::uint64_t>(3));
    CT_CHECK_EQ(health["control"].value("state_changes", std::uint64_t(0)),
                static_cast<std::uint64_t>(2));

    CT_CHECK_TRUE(health["last_error"].is_string());
    CT_CHECK_TRUE(health["last_error"].get<std::string>().find('\n') == std::string::npos);

    // 健康接口不包含 payload/raw 内容。
    CT_CHECK_FALSE(health.contains("payload"));
    CT_CHECK_FALSE(health.contains("raw"));
}

void test_last_error_null_when_empty() {
    HealthInputs inputs;
    const json health = json::parse(probe::connector::build_health_json(inputs));
    CT_CHECK_TRUE(health["last_error"].is_null());
    CT_CHECK_EQ(health.value("state", std::string("x")), std::string("C"));
}

}  // namespace

int main() {
    test_health_json_contract();
    test_last_error_null_when_empty();
    return connector_test::finish("connector_health_test");
}
