#pragma once

// Kafka producer 抽象与 v1 mock 实现。
//
// v1 只验收 mock Kafka（issue #70）：不接真实平台 Kafka，也不在 connector 内实现
// 缓存/Broker 重试队列。mock sink 将每条 record 追加到
//   <mock.dir>/<topic>.ndjson
// 每行是一个 JSON 对象：
//   {"topic":"probe.zeek.v1","partition":0,"offset":12,"key":"1:abc",
//    "timestamp_ms":1798202096789,"value":{<SPK-03 envelope>}}
// 供 fixture/CI 按 topic 消费并校验；partition 由 key 的 FNV-1a 决定（空键轮询）。
//
// 真实 Kafka（SASL_SSL/TLS）在后续阶段接入；届时只需新增一个 IKafkaProducer 实现，
// 失败语义（重试/退避/丢弃/停业务）保持不变。

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "probe/connector/config.hpp"

namespace probe {
namespace connector {

struct PublishOutcome {
    bool delivered = false;
    std::string error;
};

class IKafkaProducer {
public:
    virtual ~IKafkaProducer() = default;

    // 返回 delivered=true 仅代表 mock broker/broker ack，不代表平台已消费。
    // 实现必须线程安全；不得在内部无限缓存待投递事件。
    virtual PublishOutcome publish(const std::string& topic, const std::string& key,
                                   const std::string& value) = 0;

    virtual const char* kind() const noexcept = 0;
};

// 进程内 mock：单测/组件测试使用，可注入失败。
class MemoryKafkaProducer final : public IKafkaProducer {
public:
    struct Record {
        std::string topic;
        std::string key;
        std::string value;
        std::uint32_t partition = 0;
        std::uint64_t offset = 0;
    };

    explicit MemoryKafkaProducer(std::uint32_t partitions = 4);

    PublishOutcome publish(const std::string& topic, const std::string& key,
                           const std::string& value) override;
    const char* kind() const noexcept override { return "memory"; }

    void set_available(bool available);
    // 接下来 n 次 publish 返回失败（用于重试/丢弃测试）。
    void fail_next(std::uint32_t n);

    std::vector<Record> records() const;
    std::size_t record_count() const;

private:
    mutable std::mutex mutex_;
    std::uint32_t partitions_;
    bool available_ = true;
    std::uint32_t failures_left_ = 0;
    std::vector<Record> records_;
    std::map<std::string, std::uint64_t> offsets_;
    std::map<std::string, std::uint32_t> round_robin_;
};

// NDJSON mock Kafka：可被外部 fixture 消费，CI 可重复。
class NdjsonKafkaProducer final : public IKafkaProducer {
public:
    NdjsonKafkaProducer(const MockKafkaConfig& config, std::string& error);
    ~NdjsonKafkaProducer() override;

    NdjsonKafkaProducer(const NdjsonKafkaProducer&) = delete;
    NdjsonKafkaProducer& operator=(const NdjsonKafkaProducer&) = delete;

    PublishOutcome publish(const std::string& topic, const std::string& key,
                           const std::string& value) override;
    const char* kind() const noexcept override { return "ndjson"; }

    const std::string& directory() const noexcept { return config_.dir; }

private:
    int open_topic_locked(const std::string& topic, std::string& error);
    std::uint32_t choose_partition_locked(const std::string& topic, const std::string& key);

    MockKafkaConfig config_;
    mutable std::mutex mutex_;
    std::map<std::string, int> fds_;
    std::map<std::string, std::uint64_t> offsets_;
    std::map<std::string, std::uint32_t> round_robin_;
};

// Kafka metadata/admin 探活抽象。C 状态只能由探活结果驱动，不能用“producer 队列满”猜。
class IKafkaProbe {
public:
    virtual ~IKafkaProbe() = default;
    virtual bool probe(std::string& error) = 0;
};

class StaticKafkaProbe final : public IKafkaProbe {
public:
    explicit StaticKafkaProbe(bool available) : available_(available) {}
    bool probe(std::string& error) override;

    void set_available(bool available) noexcept { available_ = available; }

private:
    bool available_;
};

// mock-only：读取 <mock.probe_file>，内容 down/unavailable/fail/false 视为不可达；
// 文件缺失视为可用（mock Kafka 默认在线），其它内容视为可用。
class FileKafkaProbe final : public IKafkaProbe {
public:
    explicit FileKafkaProbe(std::string path) : path_(std::move(path)) {}
    bool probe(std::string& error) override;

private:
    std::string path_;
};

std::unique_ptr<IKafkaProducer> create_mock_kafka_producer(const KafkaConfig& config,
                                                           std::string& error);
std::unique_ptr<IKafkaProbe> create_mock_kafka_probe(const KafkaConfig& config,
                                                     std::string& error);

}  // namespace connector
}  // namespace probe
