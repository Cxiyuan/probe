#pragma once

// 单路 veth 分发模块契约（contract-v1.4.0）：后端分析引擎只保留 zeek。
// 建链职责、MTU 与状态机见 docs/interfaces/02-module-contracts.md 第 4 节与需求基线 §8/§9。
// v1.4.0 起支持把对端 veth 直接建入容器 netns，并由程序配置对端 MTU/up。

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "probe/network.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"

namespace probe {

// EMSGSIZE 窗口口径（需求基线 §9.2）：最近 1000 次确定性发送（kOk/kPayloadTooLarge）中
// 样本 ≥100、错误 ≥3 且占比 ≥1%，或 10 秒内累计 ≥100 次才触发 kMtuMismatch。
// 10 秒桶必须按读取时刻过期；静默后读取不得沿用旧窗口告警。
enum class EngineState : std::uint8_t {
    kAvailable = 0,   // 链路通 + 发送 socket 正常
    kLocalMissing,    // 本端 veth 不存在（或建链失败）
    kPeerMissing,     // peer 名与配置不符，或 peer 不可解析且 carrier=0
    kPeerDown,        // 本端 admin down / carrier=0（复用链路或已见过 up）
    kPeerWaitUp,      // 本次建链、对端尚未起（created_by_program && !peer_up_seen）
    kSendFailing,     // 链路通，但 socket 未开或连续其他发送错误达到阈值
    kMtuMismatch,     // 链路通，但 EMSGSIZE 快速阈值/窗口触发（窗口读取时过期，见 §9.2）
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
        case EngineState::kPeerWaitUp:
            return "peer_wait_up";
        case EngineState::kSendFailing:
            return "send_failing";
        case EngineState::kMtuMismatch:
            return "mtu_mismatch";
    }
    return "unknown";
}

struct EngineStatus {
    Engine engine = Engine::kZeek;
    EngineState state = EngineState::kLocalMissing;
    std::string local_veth;
    std::string peer_veth;
    std::string detail;  // 仅人读，不得用于程序判定
    std::int64_t checked_at_ms = 0;

    // 结构化字段（需求基线 §9.1、§8.3）：
    bool created_by_program = false;  // 本端是否由本次进程 ensure 创建
    bool peer_up_seen = false;        // 本端建立后是否曾观测到 carrier=1（到本端消失/重建为止）
    bool peer_in_netns = false;       // 对端由程序建入容器 netns 并管理 MTU/up
    std::uint32_t effective_mtu = 0;  // 实际生效 MTU（本端）
    std::uint64_t mtu_errors = 0;     // 连续 EMSGSIZE 计数（成功发送/恢复后清零；窗口占比见 detail）
    // 最近一次 ensure 动作（create_veth_pair/set_mtu/set_up）的结果；
    // kPermissionDenied/kNameConflict/kUnsupported 在 API 上可直接区分。
    VethOpStatus veth_status = VethOpStatus::kOk;

    bool available() const noexcept { return state == EngineState::kAvailable; }
};

struct DispatchConfig {
    struct EngineEndpoint {
        std::string veth;
        std::string peer;
        // 对端 veth 的目标 netns：非空时程序把 peer 直接建入该 netns，
        // 并在该 netns 内设置 peer 的 MTU 与 up。取值形式：
        //   - 数字：容器 PID（经 nsenter -t <pid> -n 访问）
        //   - 名称：命名 netns（经 ip -n <name> 访问，需 /run/netns 或 /var/run/netns 注册）
        // 与 netns_pidfile 互斥；两者都为空表示沿用旧行为（对端留在宿主 netns，由引擎侧管理）。
        std::string netns;
        // PID 文件路径。每次 ensure 重新读取，容器重启换 PID 后能自愈。
        // 文件内容必须是正整数 PID（允许首尾空白）。与 netns 互斥。
        std::string netns_pidfile;
    };

    // 默认只保留 zeek；dpi/suricata 已在 v1.4.0 移除。
    std::array<EngineEndpoint, kEngineCount> endpoints = {{
        EngineEndpoint{"zeek-out", "zeek-in", "", ""},
    }};

    // 待发送队列容量（帧数）。队列满时丢弃并计数，绝不阻塞收包线程。
    std::size_t queue_capacity = 4096;
    std::int32_t health_interval_ms = 1000;
    // 连续发送失败/连续 EMSGSIZE 的快速阈值；EMSGSIZE 另受 §9.2 窗口口径约束
    // （样本/占比/10 秒突发按读取时刻过期）。
    std::int32_t send_error_degrade_threshold = 3;

    // 配置值：0 = 继承抓包接口 MTU（由框架解析）。
    std::uint32_t veth_mtu = 0;

    // 是否由本程序执行 ensure 建链（默认 true）。false 时只检测、不创建。
    // v1.4.0 裁定（取代 item 58 的“只配置本端”）：
    //   - 未配置 netns：程序成对创建，只配置本端 MTU/up；对端由引擎侧管理；
    //   - 配置了 netns：程序把对端直接建入目标 netns，并在该 netns 内配置
    //     对端 MTU/up（两端 MTU 同为 resolved_veth_mtu），链路就绪由程序保证。
    // 创建动作经 INetworkSystem::create_veth_pair/set_mtu/set_up 注入；需要 CAP_NET_ADMIN。
    bool create_veth = true;

    // ---- 以下由框架在 create_dispatch/start 之前填充，配置文件不解析 ----
    std::uint32_t resolved_veth_mtu = 0;  // 实际用于本端（netns 模式下也用于对端）的 MTU
    // 仅配置了 netns/netns_pidfile 时非空：解析当前目标 netns（PID 或命名 netns）。
    // 每次 ensure 调用；返回 false 时 error 说明原因（如 pidfile 缺失/为空/非法），
    // dispatch 保持 local_missing 并记录 veth_status=netns_unavailable，下一轮重试。
    std::function<bool(std::string& target, std::string& error)> netns_target_provider;
    // 仅继承模式（veth_mtu==0）非空：运行期 kMtuMismatch 恢复时重采样候选接口 MTU；
    // 返回 0 表示取不到。实现须线程安全。
    std::function<std::uint32_t()> inherit_mtu_provider;
};

class IDispatch {
public:
    virtual ~IDispatch() = default;

    // 打开发送 socket、执行 ensure 建链/复用、启动工作线程 + 健康检查线程。
    // 建链失败、单路 veth 缺失均不是启动错误；只影响该路状态。
    // 必须经 INetworkSystem 访问接口状态、socket 与建链原语，不得直接读 sysfs/建链（便于单测注入）。
    virtual OpResult start() = 0;

    // 停止接收新帧（submit 变为空操作并计数）、排空队列、join 工作与健康线程。幂等。
    virtual void stop() = 0;

    // 提交一帧。仅允许 capture 线程调用；实现内部拷贝入队，不保存 FrameView。
    //  - 全部引擎均不可用：立即丢弃并计入 all_down_drops；
    //  - 队列已满：丢弃并计入 queue_drops；
    //  - 否则拷贝入队并计入 accepted。
    virtual void submit(FrameView frame) = 0;

    // 最近一次健康检查结果，任意线程可调用。
    virtual EngineStatus status(Engine engine) const = 0;

    // 立即执行一次健康检查（含 ensure 重试、MTU 恢复检查）并更新缓存；线程安全。
    // 供单测确定性触发与运维诊断使用；周期检查仍按 health_interval_ms 执行。
    virtual void check_once() = 0;

    virtual bool any_available() const noexcept = 0;
};

std::unique_ptr<IDispatch> create_dispatch(const DispatchConfig& config, INetworkSystem& network,
                                           IStats& stats, ILogger& logger, std::string& error);

}  // namespace probe
