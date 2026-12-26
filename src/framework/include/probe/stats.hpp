#pragma once

// 统计模块契约（contract-v1.5.0）。
// 计数口径见 src/framework/CONTRACT-v1.5.0.md 与 03-http-api.md。

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "probe/business.hpp"
#include "probe/spool.hpp"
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

// pcap spool 的计数与当前值（FEAT-02）。累计字段只增不减；gauge 字段反映最近一次
// 发布时刻。淘汰/丢弃按原因分开命名，不复用同一个 drop 计数（SPK-04 §5）。
struct SpoolGauges {
    bool enabled = false;
    bool running = false;
    bool handoff_enabled = false;
    SpoolState state = SpoolState::kDisabled;

    // 累计计数
    // frames_written/bytes_written 只统计已 fsync+close+rename 完成的段；当前 .part
    // 中的记录先体现在 current_segment_bytes，段完成时提交。
    std::uint64_t frames_written = 0;
    std::uint64_t bytes_written = 0;
    std::uint64_t queue_drops = 0;  // 有界队列满（含拷贝失败），不阻塞 capture
    std::uint64_t queue_drop_bytes = 0;
    // 非正常状态期间丢弃的帧，以及“已写出但整段被丢弃”（写/fsync/close/rename
    // 失败）的帧；与 frames_written 互斥，用于对账。
    std::uint64_t degraded_drops = 0;
    std::uint64_t degraded_drop_bytes = 0;
    std::uint64_t write_errors = 0;  // 建段/写/fsync/close/rename/删除失败（含权限/满盘）
    std::uint64_t short_writes = 0;  // 短写次数（重试后仍成功，用于诊断）
    std::uint64_t fsync_errors = 0;
    std::uint64_t segments_completed = 0;
    std::uint64_t segments_evicted_budget = 0;     // 超 max_bytes 删除最旧完整段
    std::uint64_t segments_evicted_retention = 0;  // 超 retention_ms 删除最旧完整段
    std::uint64_t bytes_evicted_budget = 0;
    std::uint64_t bytes_evicted_retention = 0;
    std::uint64_t startup_partials_removed = 0;  // 启动恢复删除的未完成 .part 段
    std::uint64_t startup_files_skipped = 0;     // 启动时无法识别/校验不通过而保留的文件
    std::uint64_t disk_low_events = 0;           // 进入 disk_low 的次数
    std::uint64_t disk_recovered_events = 0;     // 从 disk_low/write_error 恢复的次数
    std::uint64_t budget_warnings = 0;           // 启动时预算超出磁盘容量的告警次数

    // FEAT-03 handoff（FEAT-06b 暴露 gauge）。linked/pending 是当前完整段的快照：
    // linked_segments = 已成功建立 ready 链接（或确认已被容器移入 quarantine）的段；
    // pending_links = 尚未成功链接、等待周期重试的段；errors 是进程启动以来的
    // 链接/删除/扫描失败累计次数（只增不减），last_error 为最近一条脱敏错误文本。
    std::string handoff_dir;
    std::uint64_t handoff_linked_segments = 0;
    std::uint64_t handoff_pending_links = 0;
    std::uint64_t handoff_errors = 0;
    std::string handoff_last_error;

    // 当前值（gauge）
    std::uint64_t used_bytes = 0;  // 完整段 + 当前段（含 pcap 全局头）
    std::uint64_t max_bytes = 0;   // 生效上限（可能因磁盘容量被收紧）
    std::uint64_t watermark_bytes = 0;  // combined watermark = 磁盘容量 - min_free；0 = 未知
    std::uint64_t segment_bytes = 0;
    std::uint64_t retention_ms = 0;
    std::uint64_t segment_count = 0;
    std::uint64_t current_segment_bytes = 0;
    std::int64_t current_segment_started_ms = 0;  // Unix epoch ms；0 = 无当前段
    std::int64_t oldest_segment_started_ms = 0;   // 最旧完整段的起始时间
    std::uint64_t queue_depth = 0;
    std::uint64_t queue_bytes = 0;
    std::uint64_t free_bytes = 0;  // 最近一次 statvfs 的可用空间；0 = 未知
    std::uint64_t min_free_bytes = 0;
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
    SpoolGauges spool;
    // FEAT-06b：业务状态机与 capture 线程真实状态（由 BusinessController 发布）。
    BusinessStatus business;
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

    // pcap spool 计数/状态（FEAT-02）。默认空实现。只能由 spool worker 线程调用；
    // 实现可以在此加与 snapshot 共享的互斥锁（该锁不与 capture 线程的 on_* 共享）。
    virtual void on_spool_gauges(const SpoolGauges& gauges) noexcept { (void)gauges; }

    // 业务状态机/capture 真实状态（FEAT-06b）。默认空实现。由 BusinessController
    // 在状态切换或失败更新时调用；实现需线程安全（不与 capture 线程的 on_* 共享锁）。
    virtual void on_business_status(const BusinessStatus& status) noexcept { (void)status; }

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
