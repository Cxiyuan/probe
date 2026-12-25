#pragma once

// 统计模块契约（contract-v1.4.0）。
// 计数口径见 docs/interfaces/02-module-contracts.md 与 03-http-api.md。

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "probe/types.hpp"

namespace probe {

struct Counter {
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
};

struct Rates {
    Counter last_1s;
    Counter last_5s;
    Counter last_60s;
};

struct EngineCounters {
    Counter sent;
    Counter send_errors;
    Counter unavailable_drops;
    Counter mtu_errors;  // EMSGSIZE 单列，不计入 send_errors（需求基线 §8.3.4）
    Rates sent_rates;
};

// 流级筛选审计事件（FEAT-01）。计数只按次数累计，不按字节。
enum class FlowEvent : std::uint8_t {
    kNew = 0,          // 新建并写入流表
    kHit,              // 命中已建流，复用决策
    kDeny,             // 新流被规则拒绝
    kDenyCacheHit,     // 命中 deny cache，未重复跑规则
    kDenyCacheEvict,   // deny cache 容量/过期淘汰
    kTimeout,          // idle timeout 拆流
    kEvict,            // 容量 fail_open 下淘汰 LRU 流
    kCapacityDrop,     // 容量 fail_closed 下新流被丢弃
    kInternalError,    // 筛选器/流表内部错误（按策略处理）
    kNoSnapshot,       // 无规则快照，fail-closed
    kDispatchError,    // dispatch 提交异常（App 审计）
    kMalformedFrame,   // 畸形 IPv4/截断帧（不建流）
    kFragmentBuffered, // 非首分片进入有界缓存
    kFragmentReleased, // 缓存分片随首片判定放行
    kFragmentDropped,  // 缓存分片被判定丢弃
    kFragmentOverflow, // 分片缓存溢出，当前分片丢弃
    kFragmentTimeout,  // 分片缓存超时，整组丢弃
};

struct FlowGauges {
    std::uint64_t active_flows = 0;
    std::uint64_t deny_cache_entries = 0;
    std::uint64_t buffered_fragments = 0;
    std::uint64_t buffered_fragment_bytes = 0;
};

struct FlowCounters {
    std::uint64_t new_flows = 0;
    std::uint64_t hits = 0;
    std::uint64_t denied = 0;
    std::uint64_t deny_cache_hits = 0;
    std::uint64_t deny_cache_evictions = 0;
    std::uint64_t timeouts = 0;
    std::uint64_t evictions = 0;
    std::uint64_t capacity_drops = 0;
    std::uint64_t internal_errors = 0;
    std::uint64_t no_snapshot = 0;
    std::uint64_t dispatch_errors = 0;
    std::uint64_t malformed_frames = 0;
    std::uint64_t fragments_buffered = 0;
    std::uint64_t fragments_released = 0;
    std::uint64_t fragments_dropped = 0;
    std::uint64_t fragment_overflows = 0;
    std::uint64_t fragment_timeouts = 0;
    // gauge（非累计）
    std::uint64_t active_flows = 0;
    std::uint64_t deny_cache_entries = 0;
    std::uint64_t buffered_fragments = 0;
    std::uint64_t buffered_fragment_bytes = 0;
};

struct StatsSnapshot {
    std::uint64_t uptime_ms = 0;
    Counter captured;
    Counter matched;
    Counter filtered_out;
    Counter accepted;
    Counter queue_drops;
    Counter all_down_drops;
    Rates captured_rates;
    std::array<EngineCounters, kEngineCount> engines{};
    FlowCounters flow;
};

// 计数类接口由 capture 线程、dispatch 工作线程与 API 线程并发调用，实现必须线程安全。
// 所有 on_xxx 调用传入二层帧长度（字节，含以太网头，不含 FCS）。
class IStats {
public:
    virtual ~IStats() = default;

    virtual void on_captured(std::size_t bytes) noexcept = 0;
    virtual void on_matched(std::size_t bytes) noexcept = 0;
    virtual void on_filtered_out(std::size_t bytes) noexcept = 0;
    virtual void on_accepted(std::size_t bytes) noexcept = 0;
    virtual void on_queue_drop(std::size_t bytes) noexcept = 0;
    virtual void on_all_down_drop(std::size_t bytes) noexcept = 0;
    virtual void on_sent(Engine engine, std::size_t bytes) noexcept = 0;
    virtual void on_send_error(Engine engine, std::size_t bytes) noexcept = 0;
    virtual void on_mtu_error(Engine engine, std::size_t bytes) noexcept = 0;
    virtual void on_unavailable_drop(Engine engine, std::size_t bytes) noexcept = 0;

    // 流级筛选审计（FEAT-01）。默认空实现：只关心基础计数的实现可不覆盖。
    // 与 on_* 一样必须无锁、可在 capture 线程调用。
    virtual void on_flow_event(FlowEvent event) noexcept { (void)event; }
    virtual void on_flow_gauges(const FlowGauges& gauges) noexcept { (void)gauges; }

    // 快照必须可在抓包过程中调用，不阻塞收包路径。实现约束：
    //  - on_* 使用 std::atomic 以 relaxed 累加；snapshot 以 relaxed 读取，允许非严格一致视图；
    //  - snapshot 不得获取与 on_* 共享的互斥锁（速率桶由采样线程独立维护）。
    virtual StatsSnapshot snapshot() const = 0;

    // 启动/停止 1Hz 采样线程，用于计算 last_1s/5s/60s 速率。可重复调用。
    virtual OpResult start_sampling() = 0;
    virtual void stop_sampling() = 0;
};

std::unique_ptr<IStats> create_stats(ILogger& logger, std::string& error);

}  // namespace probe
