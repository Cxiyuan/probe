#include "inputs.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <utility>

#include "probe/connector/envelope.hpp"
#include "probe/connector/time_util.hpp"

namespace probe {
namespace connector {
namespace internal {

struct KafkaPublisher::Impl {
    Impl(EventQueue& queue_ref, IKafkaProducer& producer_ref, EgressStateMachine& state_ref,
         ConnectorMetrics& metrics_ref, LastError& last_error_ref, AuditLog& audit_ref,
         const RetryConfig& retry_config, ILogger& logger_ref)
        : queue(queue_ref),
          producer(producer_ref),
          state(state_ref),
          metrics(metrics_ref),
          last_error(last_error_ref),
          audit(audit_ref),
          retry(retry_config),
          logger(logger_ref) {}

    EventQueue& queue;
    IKafkaProducer& producer;
    EgressStateMachine& state;
    ConnectorMetrics& metrics;
    LastError& last_error;
    AuditLog& audit;
    RetryConfig retry;
    ILogger& logger;
    std::atomic<bool> stop_requested{false};
    std::atomic<std::uint64_t> deadline_ms{0};
    std::thread thread;

    void update_depth() {
        const std::uint64_t depth = static_cast<std::uint64_t>(queue.size());
        metrics.queue_depth.store(depth, std::memory_order_relaxed);
        gauge_max(metrics.queue_high_water, depth);
    }

    void drop_reason(const QueuedEvent& event, std::atomic<std::uint64_t>& counter,
                     const char* reason) {
        counter_add(counter);
        audit.drop(reason, event.topic + " event_type=" + event.event_type);
        update_depth();
    }

    void sleep_backoff(std::uint64_t milliseconds) {
        if (stop_requested.load(std::memory_order_relaxed)) {
            return;
        }
        const auto end = monotonic_now_ms() + milliseconds;
        while (!stop_requested.load(std::memory_order_relaxed) && monotonic_now_ms() < end) {
            const std::uint64_t remaining = end - monotonic_now_ms();
            std::this_thread::sleep_for(std::chrono::milliseconds(std::min<std::uint64_t>(
                remaining, 20)));
        }
    }

    PublishOutcome publish_with_retry(const QueuedEvent& event, bool& exhausted) {
        exhausted = false;
        PublishOutcome outcome;
        for (std::uint32_t attempt = 0; attempt < retry.max_attempts; ++attempt) {
            if (attempt > 0) {
                counter_add(metrics.publish_retries);
                const std::uint64_t backoff = std::min<std::uint64_t>(
                    static_cast<std::uint64_t>(retry.initial_backoff_ms) << (attempt - 1U),
                    retry.max_backoff_ms);
                sleep_backoff(backoff);
            }
            counter_add(metrics.publish_attempts);
            outcome = producer.publish(event.topic, event.key, event.value);
            if (outcome.delivered) {
                return outcome;
            }
            if (stop_requested.load(std::memory_order_relaxed) &&
                monotonic_now_ms() >= deadline_ms.load(std::memory_order_relaxed)) {
                return outcome;
            }
        }
        exhausted = true;
        return outcome;
    }

    void loop() {
        for (;;) {
            if (stop_requested.load(std::memory_order_relaxed) && queue.empty()) {
                break;
            }
            QueuedEvent event;
            const bool popped = queue.wait_pop(event, std::chrono::milliseconds(50));
            if (!popped) {
                if (stop_requested.load(std::memory_order_relaxed) && queue.empty()) {
                    break;
                }
                continue;
            }
            const bool deadline_reached =
                stop_requested.load(std::memory_order_relaxed) &&
                monotonic_now_ms() >= deadline_ms.load(std::memory_order_relaxed);
            if (deadline_reached) {
                drop_reason(event, metrics.dropped_shutdown, "shutdown_deadline");
                continue;
            }
            if (!state.accepting_data()) {
                bool recovered = false;
                if (state.state() == ControlState::kA) {
                    // A 已发布但 accepting 尚未打开：保留当前记录短暂等待，
                    // 不能误判为 C 而丢弃。
                    for (int i = 0; i < 20; ++i) {
                        if (state.accepting_data()) {
                            recovered = true;
                            break;
                        }
                        std::this_thread::sleep_for(std::chrono::milliseconds(5));
                    }
                }
                if (!recovered && !state.accepting_data()) {
                    if (stop_requested.load(std::memory_order_relaxed) &&
                        monotonic_now_ms() >=
                            deadline_ms.load(std::memory_order_relaxed)) {
                        drop_reason(event, metrics.dropped_shutdown, "shutdown_deadline");
                    } else {
                        drop_reason(event, metrics.dropped_c_state, "c_state_drop");
                    }
                    continue;
                }
            }

            bool exhausted = false;
            const PublishOutcome outcome = publish_with_retry(event, exhausted);
            if (outcome.delivered) {
                counter_add(metrics.published);
                if (event.topic == kZeekTopic) {
                    counter_add(metrics.published_zeek);
                } else if (event.topic == kSuricataAlertTopic) {
                    counter_add(metrics.published_suricata);
                }
            } else if (stop_requested.load(std::memory_order_relaxed) &&
                       monotonic_now_ms() >= deadline_ms.load(std::memory_order_relaxed)) {
                // 停机排空超时：已取出的记录也必须计入 shutdown drop 并审计。
                drop_reason(event, metrics.dropped_shutdown, "shutdown_deadline");
                continue;
            } else {
                counter_add(metrics.publish_failures);
                if (exhausted) {
                    counter_add(metrics.dropped_retry_exhausted);
                }
                const std::string detail =
                    "publish " + event.topic + " failed: " + outcome.error;
                last_error.set(detail, monotonic_now_ms());
                audit.drop("publish_failed",
                           event.topic + " event_type=" + event.event_type + " " +
                               outcome.error);
            }
            update_depth();
        }
    }
};

KafkaPublisher::KafkaPublisher(EventQueue& queue, IKafkaProducer& producer,
                               EgressStateMachine& state, ConnectorMetrics& metrics,
                               LastError& last_error, AuditLog& audit,
                               const RetryConfig& retry, ILogger& logger)
    : impl_(std::make_unique<Impl>(queue, producer, state, metrics, last_error, audit, retry,
                                   logger)) {}

KafkaPublisher::~KafkaPublisher() {
    impl_->stop_requested.store(true, std::memory_order_relaxed);
    impl_->deadline_ms.store(monotonic_now_ms(), std::memory_order_relaxed);
    if (impl_->thread.joinable()) {
        impl_->thread.join();
    }
}

void KafkaPublisher::start() {
    if (impl_->thread.joinable()) {
        return;
    }
    impl_->thread = std::thread([this]() { impl_->loop(); });
}

void KafkaPublisher::stop_and_drain(std::chrono::milliseconds timeout) {
    impl_->deadline_ms.store(monotonic_now_ms() +
                                 static_cast<std::uint64_t>(timeout.count()),
                             std::memory_order_relaxed);
    impl_->stop_requested.store(true, std::memory_order_relaxed);
    if (impl_->thread.joinable()) {
        impl_->thread.join();
    }
    const std::size_t remaining = impl_->queue.drain();
    if (remaining > 0) {
        counter_add(impl_->metrics.dropped_shutdown, remaining);
        impl_->audit.drop("shutdown_remaining", "count=" + std::to_string(remaining));
        impl_->logger.log(LogLevel::kWarn,
                          "publisher: shutdown drain timed out, dropped " +
                              std::to_string(remaining) + " queued records");
        impl_->update_depth();
    }
}

}  // namespace internal
}  // namespace connector
}  // namespace probe
