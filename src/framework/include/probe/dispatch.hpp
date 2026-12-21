#pragma once

// 三路 veth 分发模块契约（contract-v1）。
// 状态判定算法见 docs/interfaces/02-module-contracts.md 第 5 节。

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "probe/network.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"

namespace probe {

enum class EngineState : std::uint8_t {
    kAvailable = 0,    // 本端存在、admin up、peer 存在、链路 up（carrier=1）、发送 socket 可用
    kLocalMissing,     // 本端 veth 不存在
    kPeerMissing,      // 本端存在，但 iflink 指向的 peer 不可解析且 carrier=0
    kPeerDown,         // 本端存在，但 admin down / carrier=0 / operstate 非 up
    kSendFailing,      // 连续发送失败达到阈值，暂停该路直至下次健康检查成功
};

inline const char* engine_state_name(EngineState state) noexcept {
    switch (state) {
        case EngineState::kAvailable:
            return "available";
        case EngineState::kLocalMissing:
            return "local_missing";
        case EngineState::kPeerMissing:
            return "peer_missing";
        case EngineState::kPeerDown:
            return "peer_down";
        case EngineState::kSendFailing:
            return "send_failing";
    }
    return "unknown";
}

struct EngineStatus {
    Engine engine = Engine::kDpi;
    EngineState state = EngineState::kLocalMissing;
    std::string local_veth;
    std::string peer_veth;
    std::string detail;
    std::int64_t checked_at_ms = 0;

    bool available() const noexcept { return state == EngineState::kAvailable; }
};

struct DispatchConfig {
    struct EngineEndpoint {
        std::string veth;
        std::string peer;
    };

    std::array<EngineEndpoint, kEngineCount> endpoints = {{
        EngineEndpoint{"tcap-dpi0", "tcap-dpi1"},
        EngineEndpoint{"tcap-suricata0", "tcap-suricata1"},
        EngineEndpoint{"tcap-zeek0", "tcap-zeek1"},
    }};

    // 待发送队列容量（帧数）。队列满时丢弃并计数，绝不阻塞收包线程。
    std::size_t queue_capacity = 4096;
    std::int32_t health_interval_ms = 1000;
    // 某一路连续发送失败达到该阈值后标记 kSendFailing。
    std::int32_t send_error_degrade_threshold = 3;
};

class IDispatch {
public:
    virtual ~IDispatch() = default;

    // 打开发送 socket 并启动工作线程 + 健康检查线程。单路 veth 缺失不是启动错误。
    // 必须经 INetworkSystem 访问接口状态与 socket；不得直接读 sysfs/创建 socket（便于单测注入）。
    virtual OpResult start() = 0;

    // 停止接收新帧，排空队列后退出线程。幂等。
    virtual void stop() = 0;

    // 提交一帧。仅允许 capture 线程调用；实现内部拷贝入队，不保存 FrameView。
    //  - 三路全部不可用：立即丢弃并计入 all_down_drops；
    //  - 队列已满：丢弃并计入 queue_drops；
    //  - 否则拷贝入队并计入 accepted。
    virtual void submit(FrameView frame) = 0;

    // 最近一次健康检查结果，任意线程可调用。
    virtual EngineStatus status(Engine engine) const = 0;

    virtual bool any_available() const noexcept = 0;
};

std::unique_ptr<IDispatch> create_dispatch(const DispatchConfig& config, INetworkSystem& network,
                                           IStats& stats, ILogger& logger, std::string& error);

}  // namespace probe
