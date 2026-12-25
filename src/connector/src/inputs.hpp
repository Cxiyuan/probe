#pragma once

// 数据面输入服务器（connector 为 UDS server）。
//
// Zeek（SPK-01）：每个连接一个 reader 线程解码 DATA 帧；按 ACK 策略回 0 OK；
// 队列满回 BACKPRESSURE；C 状态逐帧回 KAFKA_UNAVAILABLE；停机回 CONNECTOR_STOPPING。
// Suricata（SPK-02）：unix_stream NDJSON，仅 alert；无响应通道，C/背压时丢弃并审计。

#include <chrono>
#include <memory>
#include <string>

#include "audit.hpp"
#include "ingest.hpp"
#include "probe/connector/config.hpp"
#include "probe/connector/metrics.hpp"
#include "probe/connector/status.hpp"
#include "probe/types.hpp"

namespace probe {
namespace connector {
namespace internal {

class ZeekInputServer {
public:
    ZeekInputServer(const ZeekInputConfig& config, std::uint64_t epoch, ConnectorMetrics& metrics,
                    AuditLog& audit, EventIngestor& ingestor, ILogger& logger);
    ~ZeekInputServer();

    ZeekInputServer(const ZeekInputServer&) = delete;
    ZeekInputServer& operator=(const ZeekInputServer&) = delete;

    bool start(std::string& error);
    void stop();

    // 向所有存活连接发一条 unsolicited ERROR（seq=0）。
    void notify_kafka_unavailable(const std::string& reason);
    void notify_connector_stopping(const std::string& reason);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class EveInputServer {
public:
    EveInputServer(const SuricataInputConfig& config, ConnectorMetrics& metrics, AuditLog& audit,
                   EventIngestor& ingestor, ILogger& logger);
    ~EveInputServer();

    EveInputServer(const EveInputServer&) = delete;
    EveInputServer& operator=(const EveInputServer&) = delete;

    bool start(std::string& error);
    void stop();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// 单消费者 publisher：从有界队列取记录，按重试/退避投递到 mock Kafka。
// 投递失败只审计/计数（bounded delivery），不在 connector 内缓存。
class KafkaPublisher {
public:
    KafkaPublisher(EventQueue& queue, IKafkaProducer& producer, EgressStateMachine& state,
                   ConnectorMetrics& metrics, LastError& last_error, AuditLog& audit,
                   const RetryConfig& retry, ILogger& logger);
    ~KafkaPublisher();

    KafkaPublisher(const KafkaPublisher&) = delete;
    KafkaPublisher& operator=(const KafkaPublisher&) = delete;

    void start();

    // 请求停止并在 timeout 内排空（A 状态）；超时后丢弃剩余并审计。
    void stop_and_drain(std::chrono::milliseconds timeout);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace internal
}  // namespace connector
}  // namespace probe
