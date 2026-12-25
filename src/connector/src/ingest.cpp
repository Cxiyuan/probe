#include "ingest.hpp"

#include <utility>

#include "probe/connector/time_util.hpp"

namespace probe {
namespace connector {
namespace internal {

EventIngestor::EventIngestor(EnvelopeBuilder& builder, EventQueue& queue,
                             EgressStateMachine& state, ConnectorMetrics& metrics,
                             AuditLog& audit)
    : builder_(builder),
      queue_(queue),
      state_(state),
      metrics_(metrics),
      audit_(audit) {
    metrics_.queue_capacity.store(queue_.capacity(), std::memory_order_relaxed);
}

bool EventIngestor::accepting() const {
    return state_.accepting_data();
}

void EventIngestor::update_depth() {
    const std::uint64_t depth = static_cast<std::uint64_t>(queue_.size());
    metrics_.queue_depth.store(depth, std::memory_order_relaxed);
    gauge_max(metrics_.queue_high_water, depth);
}

IngestResult EventIngestor::ingest_zeek(const std::string& stream, std::string payload) {
    if (!accepting()) {
        // A 切换发布的极短窗口内回 BACKPRESSURE（writer 保留重试），
        // 不能回 KAFKA_UNAVAILABLE，否则会被 writer 当成权威 C 信号。
        if (state_.state() == ControlState::kA) {
            return IngestResult::kBackpressure;
        }
        counter_add(metrics_.zeek_rejected_c_state);
        audit_.drop("c_state_zeek_drop", "zeek frame rejected in C state");
        return IngestResult::kUnavailable;
    }
    BuiltEvent event;
    std::string error;
    const EnvelopeStatus status = builder_.build_zeek(stream, payload, event, error);
    switch (status) {
        case EnvelopeStatus::kOk: {
            QueuedEvent queued{event.topic, event.key, event.value, event.event_type};
            if (!queue_.try_push(std::move(queued))) {
                counter_add(metrics_.zeek_backpressure);
                audit_.drop("backpressure", "zeek stream=" + stream);
                update_depth();
                return IngestResult::kBackpressure;
            }
            counter_add(metrics_.zeek_frames_accepted);
            update_depth();
            return IngestResult::kAccepted;
        }
        case EnvelopeStatus::kUnknownStream:
            counter_add(metrics_.zeek_unknown_stream);
            audit_.drop("unknown_stream", "stream=" + stream);
            return IngestResult::kDropped;
        case EnvelopeStatus::kExcludedStream:
            counter_add(metrics_.zeek_excluded_stream);
            audit_.drop("excluded_stream", "stream=" + stream);
            return IngestResult::kDropped;
        case EnvelopeStatus::kInvalidTimestamp:
            // FEAT-05 契约：缺/非法 ts 不得伪造 observed_at，审计并丢弃。
            counter_add(metrics_.zeek_invalid_timestamp);
            audit_.drop("invalid_timestamp", "zeek stream=" + stream + ": " + error);
            return IngestResult::kDropped;
        case EnvelopeStatus::kInvalidRecord:
            counter_add(metrics_.zeek_invalid_record);
            audit_.drop("invalid_record", error);
            return IngestResult::kDropped;
        case EnvelopeStatus::kNotAlert:
            counter_add(metrics_.zeek_invalid_record);
            audit_.drop("invalid_record", error);
            return IngestResult::kDropped;
    }
    return IngestResult::kDropped;
}

IngestResult EventIngestor::ingest_eve_line(std::string line) {
    if (!accepting()) {
        if (state_.state() == ControlState::kA) {
            return IngestResult::kBackpressure;
        }
        counter_add(metrics_.eve_rejected_c_state);
        audit_.drop("c_state_eve_drop", "suricata eve line dropped in C state");
        return IngestResult::kUnavailable;
    }
    BuiltEvent event;
    std::string error;
    const EnvelopeStatus status = builder_.build_suricata_alert(line, event, error);
    switch (status) {
        case EnvelopeStatus::kOk: {
            QueuedEvent queued{event.topic, event.key, event.value, event.event_type};
            if (!queue_.try_push(std::move(queued))) {
                counter_add(metrics_.eve_backpressure);
                audit_.drop("backpressure", "suricata alert");
                update_depth();
                return IngestResult::kBackpressure;
            }
            counter_add(metrics_.eve_alerts_accepted);
            update_depth();
            return IngestResult::kAccepted;
        }
        case EnvelopeStatus::kNotAlert:
            counter_add(metrics_.eve_non_alert);
            audit_.event("non_alert", "suricata non-alert EVE record skipped");
            return IngestResult::kDropped;
        case EnvelopeStatus::kInvalidTimestamp:
            // FEAT-05 契约：alert 缺/非法 timestamp 时审计并丢弃，不得伪造 observed_at。
            counter_add(metrics_.eve_invalid_timestamp);
            audit_.drop("invalid_timestamp", "suricata alert: " + error);
            return IngestResult::kDropped;
        case EnvelopeStatus::kInvalidRecord:
            counter_add(metrics_.eve_invalid_json);
            audit_.drop("eve_invalid", error);
            return IngestResult::kDropped;
        case EnvelopeStatus::kUnknownStream:
        case EnvelopeStatus::kExcludedStream:
            counter_add(metrics_.eve_invalid_json);
            audit_.drop("eve_invalid", error);
            return IngestResult::kDropped;
    }
    return IngestResult::kDropped;
}

}  // namespace internal
}  // namespace connector
}  // namespace probe
