#pragma once

// 有界 pcap spool 契约（FEAT-02 / issue #68，WP2）。
//
// 定位：只保存“FEAT-01 流级筛选后”的副本，供最近窗口的故障排查与引擎旁证；
// 不改变原始流量、不影响 flow 决策，也不是长期存储/查询库。
// 设计、容量估算、磁盘预算与降级/恢复流程见 src/modules/spool/DESIGN.md。
//
// 线程模型：capture 线程只调用 submit()（拷贝入有界队列，绝不阻塞、绝不抛异常）；
// 写文件、fsync、轮转、淘汰全部在 spool 自己的 worker 线程完成。
// capture 永不因 spool 满盘/写失败/权限问题被反压：降级时丢弃新帧并计数。

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "probe/types.hpp"

namespace probe {

class IStats;

struct SpoolConfig {
    bool enabled = true;
    // 与 egress cache 同盘的 spool 目录（SPK-04 §5）；目录不存在时按 0700 创建，
    // 文件 0600。目录已存在时不改权限。
    std::string path = "/xbits/data/spool";

    // FEAT-03（issue #69）Suricata sidecar 交接。默认关闭，保持 FEAT-02 语义不变。
    //
    // 开启后，每个完整段（fsync + close + rename 之后）在 handoff_dir 中建立同名
    // 硬链接，作为唯一的“可消费”目录；.part 永不进入 handoff_dir。链接前显式把
    // mtime 设为关闭时间，并保证逐段严格单调（纳秒级 +1us 兜底），避免 Suricata
    // 目录模式因 `mtime <= last_processed` 永久跳过同秒完成的段。文件权限改为
    // 0640、group=handoff_gid，供非 root Suricata 容器（默认 uid/gid 10001）读取；
    // 因是硬链接，spool 目录内同一 inode 的权限也随之改变（spool 目录仍 0700）。
    // 保留窗口/预算淘汰仍由本模块负责：淘汰时先删 handoff 链接再删 spool 文件。
    // 详细契约见 src/modules/spool/DESIGN.md 与 src/suricata-eve/DESIGN.md。
    bool handoff_enabled = false;
    std::string handoff_dir = "/xbits/data/spool-ready";
    // 容器侧消费 group（默认与 probe-connector 镜像的 ops gid 一致）。
    std::uint32_t handoff_gid = 10001;

    // spool 自身的数据预算（所有完整段 + 当前段字节数）；超出后删除最旧完整段。
    // 默认 120000000000 B ≈ 15 分钟 @1 Gbps 的容量评估上限（见 DESIGN.md §3），
    // 是配置默认而不是实测值。
    std::uint64_t max_bytes = 120000000000ULL;
    // 单段轮转阈值：按大小或时间先到者触发；segment_bytes <= max_bytes。
    std::uint64_t segment_bytes = 1073741824ULL;  // 1 GiB
    std::uint32_t segment_interval_ms = 60000;
    // 保留窗口：段起始时间早于 now - retention_ms 的完整段会被删除。
    std::uint32_t retention_ms = 900000;

    // OS 预留：文件系统可用空间低于该值时停止写 spool（不侵蚀 OS 预留，
    // 也不删除其它消费者的数据）；capture 继续。见 DESIGN.md §4 的 combined watermark。
    std::uint64_t min_free_bytes = 10737418240ULL;  // 10 GiB

    // capture 线程写入的有界队列（帧数 + 字节数双上限）。溢出即丢弃并计数。
    std::size_t queue_capacity = 8192;
    std::size_t queue_bytes = 8U * 1024U * 1024U;

    // 降级后的恢复探测间隔（磁盘低水位重新 statvfs / 写失败后重试建段）。
    std::uint32_t recovery_interval_ms = 1000;
};

// 运行状态。disabled/unavailable/disk_low/write_error 时 submit 丢弃新帧并计数，
// 绝不反压 capture；状态与原因同时出现在 stats 的 spool 对象与审计日志里。
enum class SpoolState : std::uint8_t {
    kDisabled = 0,     // spool.enabled=false，完全不采集副本
    kStarting = 1,     // 正在建目录/恢复残留段
    kNormal = 2,       // 正常写入
    kDiskLow = 3,      // 文件系统可用空间低于 min_free_bytes；停止写入
    kWriteError = 4,   // 打开/写/fsync 失败后的降级；按 recovery_interval_ms 重试
    kStopped = 5,      // 已停止（进程退出路径）
    kUnavailable = 6,  // 启动失败（目录不可建/不可写等）；capture 继续运行
};

inline const char* spool_state_name(SpoolState state) noexcept {
    switch (state) {
        case SpoolState::kDisabled:
            return "disabled";
        case SpoolState::kStarting:
            return "starting";
        case SpoolState::kNormal:
            return "normal";
        case SpoolState::kDiskLow:
            return "disk_low";
        case SpoolState::kWriteError:
            return "write_error";
        case SpoolState::kStopped:
            return "stopped";
        case SpoolState::kUnavailable:
            return "unavailable";
    }
    return "unknown";
}

// 是否处于“启用但不可写”的降级状态（健康接口用）。
inline bool spool_state_degraded(SpoolState state) noexcept {
    return state == SpoolState::kDiskLow || state == SpoolState::kWriteError ||
           state == SpoolState::kUnavailable;
}

class ISpool {
public:
    virtual ~ISpool() = default;

    // 创建目录、扫描/恢复残留段并按保留策略清理，随后启动 worker 线程。
    // 目录/权限问题不致命：返回失败时状态为 kUnavailable，capture 照常运行。
    // 幂等。
    virtual OpResult start() = 0;

    // 提交一帧筛选后的副本。仅允许 capture 线程调用；实现内部拷贝入有界队列，
    // 不保存 FrameView。任何情况下都不阻塞、不抛异常：
    //  - 队列满：丢弃并计入 queue_drops；
    //  - 非正常状态（disabled/unavailable/disk_low/write_error）：丢弃并计入
    //    degraded_drops（disabled 不计数）。
    virtual void submit(FrameView frame) noexcept = 0;

    // 停止接收新帧、尽力写完队列、fsync 并完成当前段后 join worker。幂等。
    virtual void stop() = 0;

    // 当前状态，任意线程可调用。
    virtual SpoolState state() const noexcept = 0;
};

// 校验并创建 spool。配置非法时返回 nullptr 并写入 error（配置层已做同样的范围校验，
// 这里保证直接调用模块时行为一致）。构造本身不创建目录、不启动线程。
std::unique_ptr<ISpool> create_spool(const SpoolConfig& config, ILogger& logger, IStats& stats,
                                     std::string& error);

}  // namespace probe
