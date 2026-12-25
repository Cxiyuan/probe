#include "probe/connector/app.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

#include <pthread.h>
#include <signal.h>

#include "audit.hpp"
#include "event_queue.hpp"
#include "health_server.hpp"
#include "ingest.hpp"
#include "inputs.hpp"
#include "logger.hpp"
#include "probe/connector/envelope.hpp"
#include "probe/connector/health.hpp"
#include "probe/connector/producer.hpp"
#include "probe/connector/status.hpp"
#include "probe/connector/time_util.hpp"

#ifndef PROBE_VERSION
#define PROBE_VERSION "unknown"
#endif

namespace probe {
namespace connector {
namespace {

// 状态机的 A/C 变化要落到 Zeek 数据面：
//   C -> 逐帧 KAFKA_UNAVAILABLE（权威信号，writer 停业务且不缓存）
//   A -> 无需数据面通知，writer 通过控制面/重连恢复发送
class ZeekEgressBridge final : public IEgressListener {
public:
    void set_target(internal::ZeekInputServer* target) noexcept {
        target_.store(target, std::memory_order_release);
    }

    void on_kafka_unavailable(const std::string& reason) override {
        if (auto* target = target_.load(std::memory_order_acquire)) {
            target->notify_kafka_unavailable(reason);
        }
    }

    void on_kafka_available(const std::string&) override {}

private:
    std::atomic<internal::ZeekInputServer*> target_{nullptr};
};

}  // namespace

struct ConnectorApp::Impl {
    explicit Impl(ConnectorConfig config_ref)
        : config(std::move(config_ref)),
          logger(config.log_level),
          audit(logger),
          queue(config.queue.capacity),
          builder(make_context(config, ulid)) {}

    static EnvelopeContext make_context(const ConnectorConfig& config_ref,
                                        UlidGenerator& generator) {
        EnvelopeContext context;
        context.probe_id = config_ref.probe_id;
        context.id_generator = &generator;
        context.mapper = nullptr;  // FEAT-05 注入 OCSF mapper；v1 用 raw fallback
        context.now_ms = nullptr;
        return context;
    }

    HealthInputs health_inputs() {
        HealthInputs inputs;
        inputs.config = &config;
        inputs.metrics = &metrics;
        if (state_machine) {
            inputs.status = state_machine->snapshot();
        }
        inputs.last_error = last_error.message();
        inputs.producer_kind = producer ? producer->kind() : "mock";
        const std::uint64_t now = monotonic_now_ms();
        inputs.uptime_ms = now >= started_monotonic_ms ? now - started_monotonic_ms : 0;
        return inputs;
    }

    bool initialize(std::string& error) {
        std::lock_guard<std::mutex> lock(lifecycle_mutex);
        if (initialized) {
            return true;
        }
        if (shutdown_done) {
            error = "connector already shut down";
            return false;
        }

        started_monotonic_ms = monotonic_now_ms();
        epoch = make_epoch_ms();
        const std::string boot_id = read_boot_id();
        logger.log(LogLevel::kInfo,
                   std::string("probe-connector starting (probe_id=") + config.probe_id +
                       ", kafka=mock, version=" PROBE_VERSION ")");

        std::string detail;
        producer = create_mock_kafka_producer(config.kafka, detail);
        if (!producer) {
            error = "kafka producer init failed: " + detail;
            return false;
        }
        probe = create_mock_kafka_probe(config.kafka, detail);
        if (!probe) {
            error = "kafka probe init failed: " + detail;
            return false;
        }

        state_writer = std::make_unique<StateFileWriter>(config.control.state_file);
        control =
            std::make_unique<internal::ControlUdsServer>(config.control.control_socket, metrics,
                                                         logger);
        if (!control->start(detail)) {
            error = detail;
            return false;
        }
        status_publisher = std::make_unique<StatusPublisher>(*state_writer, *control, metrics,
                                                             logger);

        state_machine = std::make_unique<EgressStateMachine>(
            config.probe, config.control.heartbeat_ms, epoch, boot_id, *probe,
            *status_publisher, listener, metrics, logger);
        ingestor = std::make_unique<internal::EventIngestor>(builder, queue, *state_machine,
                                                             metrics, audit);
        zeek = std::make_unique<internal::ZeekInputServer>(config.zeek, epoch, metrics, audit,
                                                           *ingestor, logger);
        eve = std::make_unique<internal::EveInputServer>(config.suricata, metrics, audit,
                                                         *ingestor, logger);
        listener.set_target(zeek.get());
        publisher = std::make_unique<internal::KafkaPublisher>(
            queue, *producer, *state_machine, metrics, last_error, audit, config.retry, logger);

        if (config.health.port != 0) {
            health = std::make_unique<internal::HealthServer>(
                config.health,
                [this]() { return build_health_json(health_inputs()); }, logger);
        }

        // 顺序：控制面/初始 C 先落盘，再开数据面；探活成功前 writer 会收到 C。
        state_machine->start();
        publisher->start();

        if (!zeek->start(detail)) {
            error = detail;
            return false;
        }
        if (!eve->start(detail)) {
            error = detail;
            return false;
        }
        if (health && !health->start(detail)) {
            error = detail;
            return false;
        }

        initialized = true;
        logger.log(LogLevel::kInfo,
                   "connector ready: zeek=" + config.zeek.socket_path +
                       " suricata=" + config.suricata.socket_path +
                       " control=" + config.control.control_socket +
                       " state_file=" + config.control.state_file +
                       " mock_kafka=" + config.kafka.mock.dir);
        return true;
    }

    void shutdown() {
        std::lock_guard<std::mutex> lock(lifecycle_mutex);
        if (shutdown_done) {
            return;
        }
        shutdown_done = true;
        initialized = false;

        // 冻结状态机后按 SPK-04 选择数据面停机信号：
        //   A -> CONNECTOR_STOPPING（writer 按 B 缓存）
        //   C -> KAFKA_UNAVAILABLE（不要误判为 B）
        ControlState state = ControlState::kC;
        if (state_machine) {
            state = state_machine->state();
            state_machine->mark_stopping();
            if (status_publisher) {
                status_publisher->publish(state_machine->snapshot());
            }
            state_machine->stop();
        }
        if (zeek) {
            if (state == ControlState::kA) {
                zeek->notify_connector_stopping("connector stopping");
            } else {
                zeek->notify_kafka_unavailable("connector stopping while kafka unavailable");
            }
        }

        if (eve) {
            eve->stop();
        }
        if (zeek) {
            zeek->stop();
        }
        if (publisher) {
            publisher->stop_and_drain(
                std::chrono::milliseconds(config.shutdown.drain_timeout_ms));
        }
        if (health) {
            health->stop();
        }
        if (control) {
            control->stop();
        }
        metrics.queue_depth.store(static_cast<std::uint64_t>(queue.size()),
                                  std::memory_order_relaxed);
        logger.log(LogLevel::kInfo, "connector stopped");
    }

    int run() {
        sigset_t signals;
        sigemptyset(&signals);
        sigaddset(&signals, SIGINT);
        sigaddset(&signals, SIGTERM);
        // 在创建任何线程之前屏蔽信号，使所有线程继承掩码；由本线程 sigwait 消费。
        if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) {
            logger.log(LogLevel::kWarn, "failed to block termination signals");
        }

        std::string error;
        if (!initialize(error)) {
            logger.log(LogLevel::kError, "startup failed: " + error);
            shutdown();
            return 2;
        }

        for (;;) {
            int signal_number = 0;
            const int result = sigwait(&signals, &signal_number);
            if (result == EINTR) {
                continue;
            }
            if (result != 0) {
                logger.log(LogLevel::kWarn,
                           "sigwait failed (" + std::to_string(result) + "), shutting down");
                break;
            }
            logger.log(LogLevel::kInfo,
                       std::string("received ") +
                           (signal_number == SIGINT ? "SIGINT" : "SIGTERM") +
                           ", shutting down");
            break;
        }

        shutdown();
        return 0;
    }

    ConnectorConfig config;
    internal::StderrLogger logger;
    ConnectorMetrics metrics;
    LastError last_error;
    internal::AuditLog audit;
    internal::EventQueue queue;
    UlidGenerator ulid;
    EnvelopeBuilder builder;
    std::unique_ptr<IKafkaProducer> producer;
    std::unique_ptr<IKafkaProbe> probe;
    std::unique_ptr<StateFileWriter> state_writer;
    std::unique_ptr<internal::ControlUdsServer> control;
    std::unique_ptr<StatusPublisher> status_publisher;
    ZeekEgressBridge listener;
    std::unique_ptr<EgressStateMachine> state_machine;
    std::unique_ptr<internal::EventIngestor> ingestor;
    std::unique_ptr<internal::ZeekInputServer> zeek;
    std::unique_ptr<internal::EveInputServer> eve;
    std::unique_ptr<internal::KafkaPublisher> publisher;
    std::unique_ptr<internal::HealthServer> health;
    std::uint64_t epoch = 0;
    std::uint64_t started_monotonic_ms = 0;
    bool initialized = false;
    bool shutdown_done = false;
    std::mutex lifecycle_mutex;
};

ConnectorApp::ConnectorApp(ConnectorConfig config)
    : impl_(std::make_unique<Impl>(std::move(config))) {}

ConnectorApp::~ConnectorApp() {
    impl_->shutdown();
}

bool ConnectorApp::initialize(std::string& error) {
    return impl_->initialize(error);
}

void ConnectorApp::shutdown() {
    impl_->shutdown();
}

int ConnectorApp::run() {
    return impl_->run();
}

}  // namespace connector
}  // namespace probe
