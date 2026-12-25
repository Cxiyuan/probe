#pragma once

// 流级双向副本筛选契约（FEAT-01；contract-v1.4.0 的增量能力）。
//
// 语义冻结来源：src/core/flow/DESIGN.md（SPK-05）与 ADR-0001。
// 规则仍为 src_ip/dst_ip/dst_port/proto：src_ip=客户端、dst_ip=服务端、
// dst_port=服务端端口；首包按“正向 + 交换五元组回程”两次评估，canonical key
// 只用于流身份。probe 只旁路复制/转发，不阻断、不修改原始流量。

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "probe/filter.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"

namespace probe {

// 两类策略必须相互独立，不得合并成一个开关。
enum class FlowPolicy : std::uint8_t {
    kFailClosed = 0,
    kFailOpen = 1,
};

inline const char* flow_policy_name(FlowPolicy policy) noexcept {
    switch (policy) {
        case FlowPolicy::kFailClosed:
            return "fail_closed";
        case FlowPolicy::kFailOpen:
            return "fail_open";
    }
    return "unknown";
}

inline bool flow_policy_from_name(const std::string& name, FlowPolicy& out) noexcept {
    if (name == "fail_closed") {
        out = FlowPolicy::kFailClosed;
        return true;
    }
    if (name == "fail_open") {
        out = FlowPolicy::kFailOpen;
        return true;
    }
    return false;
}

struct FlowConfig {
    // 流表容量。达到上限时：
    //  - fail_closed（默认）：新流不建表、当前帧丢弃并审计，已有流继续；
    //  - fail_open：淘汰最久未使用的流以接纳新流（被淘汰流的下一个包可重建）。
    std::size_t max_flows = 65536;

    // idle timeout。probe 不得早于 Suricata 对应 flow timeout 拆流：
    // Suricata 默认 established TCP 300s、UDP 30s。
    std::uint32_t tcp_idle_timeout_ms = 300000;
    std::uint32_t udp_idle_timeout_ms = 30000;

    // 拒绝流的有界短缓存；规则快照变化时清空。
    std::uint32_t deny_cache_ttl_ms = 30000;
    std::size_t deny_cache_max_entries = 16384;

    // 容量耗尽（新流无槽位）策略；默认 fail_closed。
    FlowPolicy capacity_policy = FlowPolicy::kFailClosed;

    // 筛选器/流表内部错误策略；默认 fail_open。与容量策略独立。
    // 分片关联路径例外：未关联分片始终 fail_closed，避免碎片绕过。
    FlowPolicy internal_error_policy = FlowPolicy::kFailOpen;

    // 有界分片关联（实现参数，可通过 flow.* 覆盖）。
    std::uint32_t fragment_window_ms = 1000;
    std::size_t fragment_max_entries = 1024;
    std::size_t fragment_max_bytes = std::size_t{4} * 1024 * 1024;

    // canonical key 的 capture 维度：优先使用 FrameView::ifindex（AF_PACKET 交付值）；
    // 手工构造/单测帧 ifindex==0 时退回该 session_id。两者都保留，便于未来多 capture
    // 会话或离线回放使用非 ifindex 的会话标识。
    std::uint32_t session_id = 0;
};

// 零分配回调：forward 表示允许进入 fan-out，drop 表示过滤丢弃。
// 实现不得在回调中抛异常（App 的 dispatch 错误由 App 自行审计）。
struct FlowCallbacks {
    void* context = nullptr;
    void (*forward)(void* context, FrameView frame) = nullptr;
    void (*drop)(void* context, FrameView frame) = nullptr;
};

class IFlowClassifier {
public:
    virtual ~IFlowClassifier() = default;

    // 判定一帧。允许时调用 callbacks.forward，否则 callbacks.drop；因首片到达而
    // 释放的缓存分片也通过同一组回调按到达顺序交付（首片先交付）。
    //
    // 实现必须自行捕获内部错误，按 internal_error_policy 处理并审计，不得让异常
    // 逃逸到收包循环。snapshot 为 nullptr 时 fail-closed + 审计 no_snapshot。
    // snapshot 变化（热加载）时实现负责清空 deny cache；已建流按 idle timeout 保留。
    virtual void classify(FrameView frame,
                          const std::shared_ptr<const FilterSnapshot>& snapshot,
                          const FlowCallbacks& callbacks) = 0;
};

// 创建流分类器。config 的容量/超时参数非法时返回 nullptr 并写入 error。
std::unique_ptr<IFlowClassifier> create_flow_classifier(const FlowConfig& config, ILogger& logger,
                                                        IStats& stats, std::string& error);

}  // namespace probe
