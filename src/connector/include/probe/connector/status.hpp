#pragma once

// SPK-04 §1.1 控制面 + A/C 状态机（connector 侧）。
//
// 两个状态（B 只存在于 writer 视角，connector 不写缓存）：
//   A：connector 可用且 Kafka 可写；数据面正常接收。
//   C：Kafka 不可达；停业务。connector 保持数据 UDS 打开，逐帧回
//      KAFKA_UNAVAILABLE 错误帧，绝不写缓存、不静默接收。
//
// 排序义务（SPK-04 §1.1）：进入 C 时先把状态切到 C 并原子落盘（tmp+fsync+rename），
// 再向数据连接发 KAFKA_UNAVAILABLE，再拒绝后续数据写入。退出 C 时先发布 A，
// 再恢复接收数据。优雅停机用数据面 CONNECTOR_STOPPING（writer 按 B 处理）；
// 若停机时已是 C，则重发 KAFKA_UNAVAILABLE 而不是 STOPPING，避免误判为 B。

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "probe/connector/config.hpp"
#include "probe/connector/metrics.hpp"
#include "probe/connector/producer.hpp"

namespace probe {
namespace connector {

enum class ControlState : std::uint8_t {
    kA = 0,
    kC = 1,
};

const char* control_state_name(ControlState state) noexcept;

struct StatusSnapshot {
    ControlState state = ControlState::kC;
    std::uint64_t epoch = 0;
    std::int64_t pid = 0;
    std::string boot_id;
    std::uint64_t updated_monotonic_ms = 0;
    std::string reason;
    bool starting = true;
    bool stopping = false;
    std::uint32_t consecutive_failures = 0;
    std::uint32_t consecutive_successes = 0;
    std::uint32_t failure_threshold = 0;
    std::uint64_t last_probe_monotonic_ms = 0;
};

// 单行 JSON（不含结尾换行）：控制 UDS 状态帧与状态文件共用。
std::string status_to_json(const StatusSnapshot& snapshot);

std::string read_boot_id();
std::int64_t current_pid();
std::uint64_t make_epoch_ms();

// 原子写状态文件：tmp -> write -> fsync -> rename -> fsync(dir)。
class StateFileWriter {
public:
    explicit StateFileWriter(std::string path);

    bool write(const std::string& content, std::string& error);
    void remove() noexcept;

    const std::string& path() const noexcept { return path_; }

private:
    std::string path_;
    std::string temp_path_;
};

class ControlUdsServer {
public:
    ControlUdsServer(std::string socket_path, ConnectorMetrics& metrics, ILogger& logger);
    ~ControlUdsServer();

    ControlUdsServer(const ControlUdsServer&) = delete;
    ControlUdsServer& operator=(const ControlUdsServer&) = delete;

    bool start(std::string& error);
    void stop();

    // 缓存最近状态并广播给所有控制面客户端；发送失败的客户端被移除。
    void broadcast(const std::string& line);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class IStatusPublisher {
public:
    virtual ~IStatusPublisher() = default;
    // 必须先写状态文件，再广播控制面；返回后调用方可发送数据面错误帧。
    virtual void publish(const StatusSnapshot& snapshot) = 0;
};

class StatusPublisher final : public IStatusPublisher {
public:
    StatusPublisher(StateFileWriter& writer, ControlUdsServer& control, ConnectorMetrics& metrics,
                    ILogger& logger);

    void publish(const StatusSnapshot& snapshot) override;

private:
    StateFileWriter& writer_;
    ControlUdsServer& control_;
    ConnectorMetrics& metrics_;
    ILogger& logger_;
};

class IEgressListener {
public:
    virtual ~IEgressListener() = default;
    // 在状态文件/控制面发布 C 之后调用；实现负责向数据面发 KAFKA_UNAVAILABLE。
    virtual void on_kafka_unavailable(const std::string& reason) = 0;
    // 在状态文件/控制面发布 A 之后调用；数据面从此刻起恢复接收。
    virtual void on_kafka_available(const std::string& reason) = 0;
};

class EgressStateMachine {
public:
    EgressStateMachine(const ProbeConfig& config, std::uint32_t heartbeat_ms, std::uint64_t epoch,
                       std::string boot_id, IKafkaProbe& probe, IStatusPublisher& publisher,
                       IEgressListener& listener, ConnectorMetrics& metrics, ILogger& logger);
    ~EgressStateMachine();

    EgressStateMachine(const EgressStateMachine&) = delete;
    EgressStateMachine& operator=(const EgressStateMachine&) = delete;

    // 发布初始 C（startup_probe_pending）后启动探活/心跳线程。只能调用一次。
    void start();
    void stop();

    // 数据面是否接受记录；只有 A 且已发布 A 后为 true。
    bool accepting_data() const noexcept;
    ControlState state() const;
    StatusSnapshot snapshot() const;

    void mark_stopping();

    // 确定性入口（测试/嵌入）：不依赖后台线程。
    void handle_probe_result(bool ok, const std::string& error, std::uint64_t now_ms);
    void heartbeat(std::uint64_t now_ms);

private:
    void loop();
    StatusSnapshot snapshot_locked(std::uint64_t now_ms) const;

    ProbeConfig config_;
    std::uint32_t heartbeat_ms_;
    std::uint64_t epoch_;
    std::string boot_id_;
    IKafkaProbe& probe_;
    IStatusPublisher& publisher_;
    IEgressListener& listener_;
    ConnectorMetrics& metrics_;
    ILogger& logger_;

    mutable std::mutex mutex_;
    std::condition_variable wake_;
    std::atomic<int> state_atomic_{static_cast<int>(ControlState::kC)};
    std::atomic<bool> accepting_{false};
    std::atomic<bool> stopping_{false};
    bool started_ = false;
    bool thread_started_ = false;
    ControlState state_ = ControlState::kC;
    std::string reason_ = "startup_probe_pending";
    bool starting_ = true;
    bool stopping_status_ = false;
    std::uint32_t consecutive_failures_ = 0;
    std::uint32_t consecutive_successes_ = 0;
    std::uint64_t first_failure_ms_ = 0;
    std::uint64_t recovery_first_ok_ms_ = 0;
    std::uint64_t last_probe_ms_ = 0;
    std::uint64_t updated_ms_ = 0;
    std::thread loop_thread_;
};

}  // namespace connector
}  // namespace probe
