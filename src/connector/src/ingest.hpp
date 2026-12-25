#pragma once

// 输入归一化：Zeek 帧 / Suricata EVE 行 -> SPK-03 envelope -> 有界队列。
//
// 这里不碰 Kafka，也不写缓存：
//   - 状态非 A 时返回 kUnavailable，由数据面回 KAFKA_UNAVAILABLE（Zeek）或审计丢弃（EVE）。
//   - 队列满返回 kBackpressure（Zeek 显式回 BACKPRESSURE；EVE 无响应通道，只能丢弃审计）。
//   - 未登记 stream / notice / 非 alert / 非法 JSON / 缺（或非法）ts|timestamp
//     返回 kDropped，计数并审计；缺时间不得伪造 observed_at（FEAT-05 契约）。

#include <cstdint>
#include <string>

#include "audit.hpp"
#include "event_queue.hpp"
#include "probe/connector/config.hpp"
#include "probe/connector/envelope.hpp"
#include "probe/connector/metrics.hpp"
#include "probe/connector/status.hpp"

namespace probe {
namespace connector {
namespace internal {

enum class IngestResult : std::uint8_t {
    kAccepted = 0,
    kDropped,
    kBackpressure,
    kUnavailable,
};

class EventIngestor {
public:
    EventIngestor(EnvelopeBuilder& builder, EventQueue& queue, EgressStateMachine& state,
                  ConnectorMetrics& metrics, AuditLog& audit);

    IngestResult ingest_zeek(const std::string& stream, std::string payload);
    IngestResult ingest_eve_line(std::string line);

private:
    bool accepting() const;
    void update_depth();

    EnvelopeBuilder& builder_;
    EventQueue& queue_;
    EgressStateMachine& state_;
    ConnectorMetrics& metrics_;
    AuditLog& audit_;
};

}  // namespace internal
}  // namespace connector
}  // namespace probe
