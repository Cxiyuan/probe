#pragma once

// spool 模块内部测试注入点（不属于契约）。生产代码不调用；
// 默认走真实时钟、statvfs，且不注入写入故障。

#include <cstdint>
#include <string>

namespace probe {
namespace spool_testing {

// 单调时钟（毫秒），用于轮转间隔/恢复探测；传 nullptr 恢复 steady_clock。
using MonotonicClock = std::int64_t (*)();

// 墙钟（Unix epoch 微秒），用于 pcap 时间戳与段命名；传 nullptr 恢复 CLOCK_REALTIME。
using WallClock = std::int64_t (*)();

void set_monotonic_clock(MonotonicClock clock) noexcept;
void set_wall_clock(WallClock clock) noexcept;

// 写入故障注入：
//   0 = 关闭
//   1 = 建段/打开段文件失败（模拟权限/目录不可写，EACCES）
//   2 = 每次 write 失败（模拟 ENOSPC/EIO）
//   3 = 第一次 write 短写（半长）后恢复正常
//   4 = fsync 失败（模拟落盘失败）
//   5 = close 失败（模拟延迟写回错误；fd 仍会真实关闭）
//   6 = rename 失败（模拟完成段时 EACCES/只读目录）
void set_write_fault(unsigned mode) noexcept;

// 删除失败注入：作用于 .part 清理/淘汰路径，用于验证残留文件的重试与占用计数。
void set_remove_fail(bool fail) noexcept;

// 暂停/恢复 worker 消费队列，用于确定性的队列溢出测试。
void set_writer_stall(bool stalled) noexcept;

// 让 worker 在下一次循环抛出异常后退出（running=false，但 std::thread 仍
// joinable），用于验证异常退出后的 stop()/start() 生命周期。
void set_worker_abort(bool abort) noexcept;

// 覆盖 statvfs 可用空间（字节）；clear 恢复真实 statvfs。
void set_free_bytes_override(std::uint64_t bytes) noexcept;
void clear_free_bytes_override() noexcept;

// 覆盖 statvfs 文件系统容量（字节），用于验证 combined watermark 收紧/零预算；
// clear 恢复真实 statvfs。
void set_capacity_bytes_override(std::uint64_t bytes) noexcept;
void clear_capacity_bytes_override() noexcept;

// 段文件名：spool-<start_ms>-<seq>.pcap[.part]。供测试构造残留段；
// 生产路径使用同一函数生成，保证命名约定只有一处实现。
std::string segment_file_name(std::int64_t start_ms, std::uint64_t seq, bool partial);

}  // namespace spool_testing
}  // namespace probe
