#pragma once

// connector 运行时计数与健康字段。所有字段为原子计数，供 health 端点无锁读取；
// 不保存任何 payload/告警内容（健康接口只展示系统状态）。

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>

namespace probe {
namespace connector {

struct ConnectorMetrics {
    // Zeek 数据面（SPK-01）。
    std::atomic<std::uint64_t> zeek_active_connections{0};
    std::atomic<std::uint64_t> zeek_connections_accepted{0};
    std::atomic<std::uint64_t> zeek_frames_received{0};
    std::atomic<std::uint64_t> zeek_frames_accepted{0};
    std::atomic<std::uint64_t> zeek_rejected_c_state{0};
    std::atomic<std::uint64_t> zeek_backpressure{0};
    std::atomic<std::uint64_t> zeek_invalid_frames{0};
    std::atomic<std::uint64_t> zeek_unknown_stream{0};
    std::atomic<std::uint64_t> zeek_excluded_stream{0};
    std::atomic<std::uint64_t> zeek_invalid_record{0};
    std::atomic<std::uint64_t> zeek_timestamp_fallback{0};

    // Suricata EVE（SPK-02，unix_stream NDJSON，仅 alert）。
    std::atomic<std::uint64_t> eve_active_connections{0};
    std::atomic<std::uint64_t> eve_connections_accepted{0};
    std::atomic<std::uint64_t> eve_lines_received{0};
    std::atomic<std::uint64_t> eve_alerts_accepted{0};
    std::atomic<std::uint64_t> eve_rejected_c_state{0};
    std::atomic<std::uint64_t> eve_backpressure{0};
    std::atomic<std::uint64_t> eve_invalid_json{0};
    std::atomic<std::uint64_t> eve_line_too_long{0};
    std::atomic<std::uint64_t> eve_non_alert{0};
    std::atomic<std::uint64_t> eve_timestamp_fallback{0};

    // 有界输入队列。
    std::atomic<std::uint64_t> queue_depth{0};
    std::atomic<std::uint64_t> queue_high_water{0};
    std::atomic<std::uint64_t> queue_capacity{0};

    // 输出（producer delivery report 只是 broker ack，不等于平台消费）。
    std::atomic<std::uint64_t> publish_attempts{0};
    std::atomic<std::uint64_t> publish_retries{0};
    std::atomic<std::uint64_t> published{0};
    std::atomic<std::uint64_t> publish_failures{0};
    std::atomic<std::uint64_t> published_zeek{0};
    std::atomic<std::uint64_t> published_suricata{0};
    std::atomic<std::uint64_t> dropped_c_state{0};
    std::atomic<std::uint64_t> dropped_retry_exhausted{0};
    std::atomic<std::uint64_t> dropped_shutdown{0};

    // 控制面。
    std::atomic<std::uint64_t> state_changes{0};
    std::atomic<std::uint64_t> state_file_errors{0};
    std::atomic<std::uint64_t> control_clients_connected{0};

    ConnectorMetrics() = default;
    ConnectorMetrics(const ConnectorMetrics&) = delete;
    ConnectorMetrics& operator=(const ConnectorMetrics&) = delete;
};

void counter_add(std::atomic<std::uint64_t>& counter, std::uint64_t delta = 1) noexcept;

void gauge_max(std::atomic<std::uint64_t>& gauge, std::uint64_t value) noexcept;

// 最近一次错误（脱敏、限长），health.last_error 与日志共用。
class LastError {
public:
    void set(const std::string& message, std::uint64_t monotonic_ms);
    std::string message() const;
    std::uint64_t monotonic_ms() const;

private:
    mutable std::mutex mutex_;
    std::string message_;
    std::uint64_t monotonic_ms_ = 0;
};

}  // namespace connector
}  // namespace probe
