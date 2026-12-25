#include "probe/connector/health.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <utility>

#include <nlohmann/json.hpp>

#include "probe/connector/envelope.hpp"
#include "probe/connector/text.hpp"

namespace probe {
namespace connector {
namespace {

std::uint64_t load(const std::atomic<std::uint64_t>& value) noexcept {
    return value.load(std::memory_order_relaxed);
}

nlohmann::json counters_to_json(const ConnectorMetrics& metrics) {
    nlohmann::json inputs;
    inputs["zeek"] = {
        {"active_connections", load(metrics.zeek_active_connections)},
        {"connections_accepted", load(metrics.zeek_connections_accepted)},
        {"frames_received", load(metrics.zeek_frames_received)},
        {"frames_accepted", load(metrics.zeek_frames_accepted)},
        {"rejected_c_state", load(metrics.zeek_rejected_c_state)},
        {"backpressure", load(metrics.zeek_backpressure)},
        {"invalid_frames", load(metrics.zeek_invalid_frames)},
        {"unknown_stream", load(metrics.zeek_unknown_stream)},
        {"excluded_stream", load(metrics.zeek_excluded_stream)},
        {"invalid_record", load(metrics.zeek_invalid_record)},
        {"timestamp_fallback", load(metrics.zeek_timestamp_fallback)},
    };
    inputs["suricata"] = {
        {"active_connections", load(metrics.eve_active_connections)},
        {"connections_accepted", load(metrics.eve_connections_accepted)},
        {"lines_received", load(metrics.eve_lines_received)},
        {"alerts_accepted", load(metrics.eve_alerts_accepted)},
        {"rejected_c_state", load(metrics.eve_rejected_c_state)},
        {"backpressure", load(metrics.eve_backpressure)},
        {"invalid_json", load(metrics.eve_invalid_json)},
        {"line_too_long", load(metrics.eve_line_too_long)},
        {"non_alert", load(metrics.eve_non_alert)},
        {"timestamp_fallback", load(metrics.eve_timestamp_fallback)},
    };
    return inputs;
}

}  // namespace

std::string build_health_json(const HealthInputs& inputs) {
    nlohmann::json root;
    root["health_version"] = "1";
    // BFF 关心的顶层状态与 epoch 直接平铺，细节放在 status 子对象。
    root["state"] = control_state_name(inputs.status.state);
    root["epoch"] = inputs.status.epoch;
    root["pid"] = inputs.status.pid;
    root["uptime_ms"] = inputs.uptime_ms;

    nlohmann::json status;
    status["state"] = control_state_name(inputs.status.state);
    status["epoch"] = inputs.status.epoch;
    status["pid"] = inputs.status.pid;
    status["boot_id"] = inputs.status.boot_id;
    status["updated_monotonic_ms"] = inputs.status.updated_monotonic_ms;
    status["reason"] = sanitize_text(inputs.status.reason, 160);
    status["starting"] = inputs.status.starting;
    status["stopping"] = inputs.status.stopping;
    status["consecutive_failures"] = inputs.status.consecutive_failures;
    status["consecutive_successes"] = inputs.status.consecutive_successes;
    status["failure_threshold"] = inputs.status.failure_threshold;
    status["last_probe_monotonic_ms"] = inputs.status.last_probe_monotonic_ms;
    root["status"] = std::move(status);

    nlohmann::json kafka;
    kafka["producer"] = inputs.producer_kind == nullptr ? "mock" : inputs.producer_kind;
    kafka["topics"] = {kZeekTopic, kSuricataAlertTopic};
    if (inputs.config != nullptr) {
        kafka["mode"] = inputs.config->kafka.mode;
        kafka["bootstrap_servers"] = inputs.config->kafka.bootstrap_servers;
    }
    root["kafka"] = std::move(kafka);

    if (inputs.config != nullptr) {
        root["probe_id"] = inputs.config->probe_id;
    }

    if (inputs.metrics != nullptr) {
        const ConnectorMetrics& metrics = *inputs.metrics;
        root["inputs"] = counters_to_json(metrics);
        root["queue"] = {
            {"depth", load(metrics.queue_depth)},
            {"high_water", load(metrics.queue_high_water)},
            {"capacity", load(metrics.queue_capacity)},
        };
        root["output"] = {
            {"attempts", load(metrics.publish_attempts)},
            {"retries", load(metrics.publish_retries)},
            {"published", load(metrics.published)},
            {"failures", load(metrics.publish_failures)},
            {"published_zeek", load(metrics.published_zeek)},
            {"published_suricata", load(metrics.published_suricata)},
        };
        root["drops"] = {
            {"c_state", load(metrics.dropped_c_state)},
            {"retry_exhausted", load(metrics.dropped_retry_exhausted)},
            {"shutdown", load(metrics.dropped_shutdown)},
            {"zeek_backpressure", load(metrics.zeek_backpressure)},
            {"eve_backpressure", load(metrics.eve_backpressure)},
            {"zeek_rejected_c_state", load(metrics.zeek_rejected_c_state)},
            {"eve_rejected_c_state", load(metrics.eve_rejected_c_state)},
        };
        root["control"] = {
            {"state_changes", load(metrics.state_changes)},
            {"state_file_errors", load(metrics.state_file_errors)},
            {"control_clients_connected", load(metrics.control_clients_connected)},
        };
    }

    if (inputs.last_error.empty()) {
        root["last_error"] = nullptr;
    } else {
        root["last_error"] = sanitize_text(inputs.last_error, 200);
    }
    return root.dump();
}

}  // namespace connector
}  // namespace probe
