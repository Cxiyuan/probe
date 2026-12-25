// spool 模块：有界 pcap spool（FEAT-02 / issue #68）。
//
// 设计依据：src/modules/spool/DESIGN.md、src/egress/cache/DESIGN.md（SPK-04 §5）。
//
// 线程模型：
//  - capture 线程只调用 submit()：拷贝入有界队列（帧数 + 字节数双上限）后立即返回；
//    队列满或模块降级时丢弃并计数，绝不阻塞、绝不抛异常、绝不反压 capture；
//  - 建目录、启动恢复、写 pcap、fsync、轮转、淘汰、降级恢复全部在本模块 worker 线程；
//  - 状态/计数通过 IStats::on_spool_gauges() 发布，API 线程并发读快照。
//
// 降级（默认“保 capture、spool 优先、egress cache 可丢”）：
//  - 可用空间 < min_free_bytes：state=disk_low，停止写入、丢弃新帧、审计；
//  - 建段/写/短写/close/rename 失败：state=write_error，删除未完成的 .part，按
//    recovery_interval_ms 重试；期间丢弃新帧并审计；
//  - fsync 失败：state=write_error，删除未落盘的 .part，不 rename 成完成段；
//  - 启动目录/权限失败：state=unavailable，进程与 capture 继续；
//  - spool 自身超预算/超保留窗口：删除最旧完整段，budget/retention 分开计数。
//  - FEAT-03 handoff（默认关闭）：完整段在 handoff_dir 建同名硬链接，并显式设置
//    严格单调的 mtime、0640 + handoff_gid，供 Suricata sidecar 消费；.part 永不
//    暴露。淘汰时先删 handoff 链接再删 spool 文件，保留窗口/预算语义不变。
// 本模块只处理自己的降级与淘汰，不删除 egress cache 的任何文件，也不与之共用审计名。

#include "probe/spool.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

#include "probe/stats.hpp"
#include "probe/text.hpp"
#include "probe/types.hpp"
#include "spool_testing.hpp"

namespace probe {
namespace {

namespace fs = std::filesystem;

constexpr std::size_t kPcapGlobalHeaderBytes = 24;
constexpr std::size_t kPcapRecordHeaderBytes = 16;
constexpr std::uint32_t kPcapSnaplen = 262144;  // capture.snaplen 的最大允许值
constexpr std::uint32_t kPcapLinkTypeEthernet = 1;
constexpr std::size_t kBatchMaxFrames = 256;
constexpr std::size_t kMaxHandoffErrorBytes = 512;
constexpr std::size_t kMaxHandoffPathBytes = 4096;
constexpr std::chrono::milliseconds kWorkerWaitInterval{250};
constexpr std::int64_t kSweepIntervalMs = 1000;
constexpr std::int64_t kAuditLogIntervalMs = 30000;

std::atomic<spool_testing::MonotonicClock> g_monotonic_clock{nullptr};
std::atomic<spool_testing::WallClock> g_wall_clock{nullptr};
std::atomic<unsigned> g_write_fault{0};
std::atomic<bool> g_short_injected{false};
std::atomic<bool> g_remove_fail{false};
std::atomic<bool> g_writer_stall{false};
std::atomic<bool> g_worker_abort{false};
std::atomic<bool> g_free_override_set{false};
std::atomic<std::uint64_t> g_free_override{0};
std::atomic<bool> g_capacity_override_set{false};
std::atomic<std::uint64_t> g_capacity_override{0};

// 注意：测试时钟是不可控函数指针，statvfs/write/fsync 等系统调用也可能抛
// std::system_error（C++ 库封装），因此这些辅助函数不标 noexcept；调用它们的
// noexcept 入口（submit/worker_main/stop）都通过 try/catch 兜底。

std::int64_t monotonic_millis() {
    const spool_testing::MonotonicClock clock =
        g_monotonic_clock.load(std::memory_order_acquire);
    if (clock != nullptr) {
        return clock();
    }
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

std::int64_t wall_micros() {
    const spool_testing::WallClock clock = g_wall_clock.load(std::memory_order_acquire);
    if (clock != nullptr) {
        return clock();
    }
    struct timespec now {};
    if (::clock_gettime(CLOCK_REALTIME, &now) != 0) {
        return 0;
    }
    return static_cast<std::int64_t>(now.tv_sec) * 1000000 + now.tv_nsec / 1000;
}

std::int64_t wall_millis() { return wall_micros() / 1000; }

// 同一审计事件最多每 30 秒一条日志，避免降级/淘汰路径刷屏（状态切换总是记录）。
struct LogLimiter {
    bool logged = false;
    std::int64_t last_ms = 0;

    bool allow(std::int64_t now_ms) noexcept {
        if (!logged || now_ms < last_ms || now_ms - last_ms >= kAuditLogIntervalMs) {
            logged = true;
            last_ms = now_ms;
            return true;
        }
        return false;
    }
};

std::string describe_errno(int err) {
    return std::error_code(err, std::generic_category()).message();
}

void put_le16(std::uint8_t* out, std::uint16_t value) noexcept {
    out[0] = static_cast<std::uint8_t>(value & 0xFFU);
    out[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFU);
}

void put_le32(std::uint8_t* out, std::uint32_t value) noexcept {
    out[0] = static_cast<std::uint8_t>(value & 0xFFU);
    out[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFU);
    out[2] = static_cast<std::uint8_t>((value >> 16) & 0xFFU);
    out[3] = static_cast<std::uint8_t>((value >> 24) & 0xFFU);
}

// 经典 pcap（LINKTYPE_ETHERNET）全局头；与本项目目标一致，按小端写出。
std::array<std::uint8_t, kPcapGlobalHeaderBytes> make_pcap_global_header() noexcept {
    std::array<std::uint8_t, kPcapGlobalHeaderBytes> header{};
    put_le32(header.data() + 0, 0xA1B2C3D4U);  // magic
    put_le16(header.data() + 4, static_cast<std::uint16_t>(2));  // version_major
    put_le16(header.data() + 6, static_cast<std::uint16_t>(4));  // version_minor
    put_le32(header.data() + 8, 0);            // thiszone
    put_le32(header.data() + 12, 0);           // sigfigs
    put_le32(header.data() + 16, kPcapSnaplen);
    put_le32(header.data() + 20, kPcapLinkTypeEthernet);
    return header;
}

bool write_all(int fd, const std::uint8_t* data, std::size_t size,
               bool& short_seen) {
    std::size_t written = 0;
    while (written < size) {
        std::size_t chunk = size - written;
        const unsigned fault = g_write_fault.load(std::memory_order_relaxed);
        if (fault == 2) {
            errno = ENOSPC;
            return false;
        }
        if (fault == 3 && !g_short_injected.exchange(true, std::memory_order_relaxed)) {
            chunk /= 2;
            if (chunk == 0) {
                chunk = 1;
            }
        }
        const ssize_t result = ::write(fd, data + written, chunk);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (result == 0) {
            errno = EIO;
            return false;
        }
        const std::size_t advanced = static_cast<std::size_t>(result);
        if (advanced < size - written) {
            short_seen = true;
        }
        written += advanced;
    }
    return true;
}

bool fsync_segment(int fd) {
    if (g_write_fault.load(std::memory_order_relaxed) == 4) {
        errno = EIO;
        return false;
    }
    while (::fsync(fd) != 0) {
        if (errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

// 关闭在轮转路径中是“提交”的一部分：close 失败说明延迟写回/文件系统错误，
// 不能再把文件 rename 成完成段。注入模式 5 仍会真实关闭 fd，避免句柄泄漏。
bool close_segment(int fd) {
    if (g_write_fault.load(std::memory_order_relaxed) == 5) {
        ::close(fd);
        errno = EIO;
        return false;
    }
    return ::close(fd) == 0;
}

bool rename_segment(const fs::path& from, const fs::path& to, std::error_code& ec) {
    if (g_write_fault.load(std::memory_order_relaxed) == 6) {
        ec = std::error_code(EACCES, std::generic_category());
        return false;
    }
    fs::rename(from, to, ec);
    return !ec;
}

// 删除失败注入（独立开关）：用于验证 .part 残留计数与后续重试。
bool remove_file(const fs::path& path, std::error_code& ec) {
    if (g_remove_fail.load(std::memory_order_relaxed)) {
        ec = std::error_code(EACCES, std::generic_category());
        return false;
    }
    fs::remove(path, ec);
    return !ec;
}

// handoff 链接的 mtime：显式设置纳秒级时间戳，保证同一秒内完成的多个段也能被
// Suricata 目录模式区分（其 last_processed 比较包含 tv_nsec）。atime 保持不动。
bool set_segment_mtime(const fs::path& path, std::int64_t mtime_ns) {
    struct timespec times[2] {};
    times[0].tv_nsec = UTIME_OMIT;
    times[1].tv_sec = static_cast<time_t>(mtime_ns / 1000000000LL);
    times[1].tv_nsec = static_cast<long>(mtime_ns % 1000000000LL);
    return ::utimensat(AT_FDCWD, path.c_str(), times, 0) == 0;
}

bool parse_uint64(const std::string& text, std::size_t begin, std::size_t end,
                  std::uint64_t& out) {
    if (begin >= end) {
        return false;
    }
    std::uint64_t value = 0;
    const char* first = text.data() + begin;
    const char* last = text.data() + end;
    const auto result = std::from_chars(first, last, value);
    if (result.ec != std::errc() || result.ptr != last) {
        return false;
    }
    out = value;
    return true;
}

// 只识别本模块写出的段名 spool-<start_ms>-<seq>.pcap[.part]；其它文件一律不动。
bool parse_segment_name(const std::string& name, std::int64_t& start_ms, std::uint64_t& seq,
                        bool& partial) {
    constexpr const char* kPrefix = "spool-";
    constexpr std::size_t kPrefixLength = 6;
    constexpr const char* kPartialSuffix = ".pcap.part";
    constexpr std::size_t kPartialSuffixLength = 10;
    constexpr const char* kCompleteSuffix = ".pcap";
    constexpr std::size_t kCompleteSuffixLength = 5;

    if (name.size() <= kPrefixLength || name.compare(0, kPrefixLength, kPrefix) != 0) {
        return false;
    }
    std::size_t end = name.size();
    partial = false;
    if (name.size() >= kPartialSuffixLength &&
        name.compare(end - kPartialSuffixLength, kPartialSuffixLength, kPartialSuffix) == 0) {
        partial = true;
        end -= kPartialSuffixLength;
    } else if (name.size() >= kCompleteSuffixLength &&
               name.compare(end - kCompleteSuffixLength, kCompleteSuffixLength,
                            kCompleteSuffix) == 0) {
        end -= kCompleteSuffixLength;
    } else {
        return false;
    }
    const std::size_t dash = name.find('-', kPrefixLength);
    if (dash == std::string::npos || dash == kPrefixLength || dash + 1 >= end) {
        return false;
    }
    std::uint64_t start = 0;
    std::uint64_t sequence = 0;
    if (!parse_uint64(name, kPrefixLength, dash, start) ||
        !parse_uint64(name, dash + 1, end, sequence)) {
        return false;
    }
    // 拒绝会让 int64 时间运算溢出/无意义的文件名，以及无法再加 1 的 seq。
    if (start > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        sequence == std::numeric_limits<std::uint64_t>::max()) {
        return false;
    }
    start_ms = static_cast<std::int64_t>(start);
    seq = sequence;
    return true;
}

bool has_pcap_magic(const fs::path& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    std::array<std::uint8_t, 4> magic{};
    const ssize_t result = ::read(fd, magic.data(), magic.size());
    ::close(fd);
    return result == static_cast<ssize_t>(magic.size()) && magic[0] == 0xD4 &&
           magic[1] == 0xC3 && magic[2] == 0xB2 && magic[3] == 0xA1;
}

// quarantine 内的文件保留段名；同名再次失败时容器会加 `.N` 后缀。两者都算
// “该段已被隔离”，启动重连时必须跳过，避免重启后把坏文件重新放回 ready。
bool quarantine_contains_name(const std::set<std::string>& names,
                              const std::string& segment_name) {
    if (names.find(segment_name) != names.end()) {
        return true;
    }
    const std::string prefix = segment_name + ".";
    auto it = names.lower_bound(prefix);
    return it != names.end() && it->compare(0, prefix.size(), prefix) == 0;
}

struct QueuedFrame {
    std::vector<std::uint8_t> data;
    std::int64_t wall_us = 0;
};

struct SegmentInfo {
    fs::path path;
    std::int64_t start_ms = 0;
    std::uint64_t seq = 0;
    std::uint64_t bytes = 0;
    // handoff 链接是否已成功建立。成功后永不再建：容器把坏文件移入 quarantine
    // 后，重复补链会造成 “quarantine → 重链 → 再失败” 的无限循环。
    bool linked = false;
};

struct ScannedSegment {
    SegmentInfo info;
};

// 删除失败的未完成段：仍占用磁盘，必须继续计入 used_bytes_ 并在周期扫描中重试删除。
struct OrphanPartial {
    fs::path path;
    std::uint64_t bytes = 0;
};

// 段文件已删除、但 ready 硬链接删除失败：链接仍占 inode 空间，字节在链接删除前
// 继续计入 used_bytes_，由周期扫描重试；重启时 reconcile 也会清理残留链接。
struct OrphanHandoffLink {
    fs::path path;
    std::uint64_t bytes = 0;
};

bool has_control_character(const std::string& text) {
    for (const char value : text) {
        const auto byte = static_cast<unsigned char>(value);
        if (byte < 0x20 || byte == 0x7f) {
            return true;
        }
    }
    return false;
}

// 与框架配置层（src/framework/src/config.cpp 的 spool.* 校验）保持同一组范围：
// 直接调用 create_spool 的测试/嵌入方得到的接受/拒绝结果必须与 --check-config 一致。
bool valid_config(const SpoolConfig& config, std::string& error) {
    if (config.enabled) {
        if (config.path.empty()) {
            error = "spool.path must not be empty";
            return false;
        }
        if (has_control_character(config.path)) {
            error = "spool.path must not contain control characters";
            return false;
        }
    }
    if (config.handoff_enabled) {
        if (!config.enabled) {
            error = "spool.handoff_enabled requires spool.enabled (handoff mirrors spool segments)";
            return false;
        }
        if (config.handoff_dir.empty()) {
            error = "spool.handoff_dir must not be empty when spool.handoff_enabled is true";
            return false;
        }
        if (has_control_character(config.handoff_dir)) {
            error = "spool.handoff_dir must not contain control characters";
            return false;
        }
        if (fs::path(config.handoff_dir).lexically_normal() ==
            fs::path(config.path).lexically_normal()) {
            error = "spool.handoff_dir must differ from spool.path";
            return false;
        }
    }
    if (config.handoff_gid > 2147483647U) {
        error = "spool.handoff_gid is out of range [0, 2147483647]";
        return false;
    }
    if (config.max_bytes < 1048576ULL || config.max_bytes > 1099511627776ULL) {
        error = "spool.max_bytes is out of range [1048576, 1099511627776]";
        return false;
    }
    if (config.segment_bytes < 65536ULL || config.segment_bytes > 1099511627776ULL) {
        error = "spool.segment_bytes is out of range [65536, 1099511627776]";
        return false;
    }
    if (config.segment_bytes > config.max_bytes) {
        error = "spool.segment_bytes must not exceed spool.max_bytes";
        return false;
    }
    if (config.segment_interval_ms < 100 || config.segment_interval_ms > 3600000) {
        error = "spool.segment_interval_ms is out of range [100, 3600000]";
        return false;
    }
    if (config.retention_ms < 1000 || config.retention_ms > 86400000) {
        error = "spool.retention_ms is out of range [1000, 86400000]";
        return false;
    }
    if (config.min_free_bytes > 1099511627776ULL) {
        error = "spool.min_free_bytes is out of range [0, 1099511627776]";
        return false;
    }
    if (config.queue_capacity == 0 || config.queue_capacity > 1000000) {
        error = "spool.queue_capacity is out of range [1, 1000000]";
        return false;
    }
    if (config.queue_bytes < 1024ULL || config.queue_bytes > 1073741824ULL) {
        error = "spool.queue_bytes is out of range [1024, 1073741824]";
        return false;
    }
    if (config.recovery_interval_ms < 50 || config.recovery_interval_ms > 60000) {
        error = "spool.recovery_interval_ms is out of range [50, 60000]";
        return false;
    }
    return true;
}

class Spool final : public ISpool {
public:
    Spool(const SpoolConfig& config, ILogger& logger, IStats& stats)
        : config_(config), logger_(logger), stats_(stats) {
        effective_max_bytes_ = config_.max_bytes;
        state_.store(SpoolState::kDisabled, std::memory_order_relaxed);
    }

    ~Spool() override {
        try {
            stop();
        } catch (...) {
            (void)0;
        }
    }

    // 启动涉及目录扫描/文件系统，理论上仍可能有未用 error_code 的异常（如迭代器
    // 失效）。按契约统一收敛为 kUnavailable，绝不让启动异常终止进程。
    OpResult start() override {
        try {
            return start_impl();
        } catch (...) {
            state_.store(SpoolState::kUnavailable, std::memory_order_relaxed);
            safe_log(LogLevel::kError, "spool: start failed; capture continues");
            publish();
            return OpResult::failure(OpStatus::kStorageError, "spool: start failed");
        }
    }

private:
    OpResult start_impl() {
        std::lock_guard<std::mutex> lifecycle(lifecycle_mutex_);
        if (running_.load(std::memory_order_relaxed)) {
            return OpResult::success();  // 幂等
        }
        // 防御性兜底：worker 可能已因异常退出（running_=false）但 std::thread
        // 仍 joinable；直接对它赋新线程会 std::terminate。先 join 并把残留队列
        // 按降级丢弃处理。
        if (worker_.joinable()) {
            worker_.join();
            drop_pending_queue_as_degraded();
        }
        // stop() 通过递增 generation 取消本次扫描（不持 lifecycle 锁即可置位）。
        start_generation_ = stop_generation_.load(std::memory_order_acquire);
        if (!config_.enabled) {
            stop_requested_.store(false, std::memory_order_relaxed);
            state_.store(SpoolState::kDisabled, std::memory_order_relaxed);
            publish();
            return OpResult::success();
        }

        stop_requested_.store(false, std::memory_order_relaxed);
        // FEAT-06b：业务从 stopped 恢复到 running 会再次调用 start()。必须清空
        // 上一次运行的段索引/占用，再重新扫描目录对账；否则 recover_existing
        // 会把同一批段重复登记、used_bytes 重复累计。
        segments_.clear();
        orphan_partials_.clear();
        orphan_handoff_links_.clear();
        used_bytes_ = 0;
        effective_max_bytes_ = config_.max_bytes;
        watermark_bytes_ = 0;
        next_sweep_ms_ = 0;
        next_recovery_ms_ = 0;
        state_.store(SpoolState::kStarting, std::memory_order_relaxed);
        publish();

        std::string error;
        if (!prepare_directory(error)) {
            state_.store(SpoolState::kUnavailable, std::memory_order_relaxed);
            publish();
            log(LogLevel::kError, "spool: unavailable, capture continues: " + error);
            return OpResult::failure(OpStatus::kStorageError, "spool: " + error);
        }
        if (!prepare_handoff_directory(error)) {
            state_.store(SpoolState::kUnavailable, std::memory_order_relaxed);
            publish();
            log(LogLevel::kError,
                "spool: handoff unavailable, capture continues: " + error);
            return OpResult::failure(OpStatus::kStorageError, "spool: " + error);
        }

        initialize_budget();

        std::string recovery_error;
        if (!recover_existing(recovery_error)) {
            if (start_cancelled()) {
                return cancel_start();
            }
            state_.store(SpoolState::kUnavailable, std::memory_order_relaxed);
            publish();
            log(LogLevel::kError,
                "spool: startup recovery failed, capture continues: " + recovery_error);
            return OpResult::failure(OpStatus::kStorageError,
                                     "spool: " + recovery_error);
        }
        reconcile_handoff();
        if (start_cancelled()) {
            return cancel_start();
        }

        running_.store(true, std::memory_order_relaxed);
        if (effective_max_bytes_ == 0) {
            // 磁盘容量本身不大于 OS 预留：按 DESIGN §4 直接进入 disk_low，不写盘。
            state_.store(SpoolState::kDiskLow, std::memory_order_relaxed);
            disk_low_events_++;
            next_recovery_ms_ = monotonic_millis() + config_.recovery_interval_ms;
        } else {
            state_.store(SpoolState::kNormal, std::memory_order_relaxed);
        }
        publish();
        try {
            worker_ = std::thread([this]() { worker_main(); });
        } catch (const std::exception& ex) {
            running_.store(false, std::memory_order_relaxed);
            state_.store(SpoolState::kUnavailable, std::memory_order_relaxed);
            publish();
            log(LogLevel::kError,
                std::string("spool: cannot start worker: ") + ex.what());
            return OpResult::failure(OpStatus::kInternal, "spool: cannot start worker");
        } catch (...) {
            running_.store(false, std::memory_order_relaxed);
            state_.store(SpoolState::kUnavailable, std::memory_order_relaxed);
            publish();
            return OpResult::failure(OpStatus::kInternal, "spool: cannot start worker");
        }
        log(LogLevel::kInfo,
            std::string("spool: started at ") + config_.path + " (state=" +
                spool_state_name(state_.load(std::memory_order_relaxed)) + ", max_bytes=" +
                std::to_string(effective_max_bytes_) + ", segment_bytes=" +
                std::to_string(config_.segment_bytes) + ", retention_ms=" +
                std::to_string(config_.retention_ms) + ", recovered_segments=" +
                std::to_string(segments_.size()) +
                (config_.handoff_enabled
                     ? ", handoff=" + config_.handoff_dir + " gid=" +
                           std::to_string(config_.handoff_gid)
                     : std::string()) +
                ")");
        return OpResult::success();
    }

    // 启动扫描是否已被 stop() 取消（stop() 在取 lifecycle 锁之前递增 generation，
    // 因此即使 start 正持锁扫描也能被尽快打断）。
    bool start_cancelled() const noexcept {
        return stop_generation_.load(std::memory_order_acquire) != start_generation_;
    }

    OpResult cancel_start() {
        segments_.clear();
        orphan_partials_.clear();
        orphan_handoff_links_.clear();
        used_bytes_ = 0;
        state_.store(SpoolState::kStopped, std::memory_order_relaxed);
        publish();
        log(LogLevel::kInfo, "spool: start cancelled by stop request");
        return OpResult::failure(OpStatus::kInternal, "spool: start cancelled");
    }

public:
    void submit(FrameView frame) noexcept override {
        if (!config_.enabled || frame_empty(frame)) {
            return;
        }
        if (state_.load(std::memory_order_relaxed) != SpoolState::kNormal) {
            degraded_drops_.fetch_add(1, std::memory_order_relaxed);
            degraded_drop_bytes_.fetch_add(frame.size, std::memory_order_relaxed);
            return;
        }

        QueuedFrame queued;
        try {
            queued.data.assign(frame.data, frame.data + frame.size);
            queued.wall_us = wall_micros();
        } catch (...) {
            queue_drops_.fetch_add(1, std::memory_order_relaxed);
            queue_drop_bytes_.fetch_add(frame.size, std::memory_order_relaxed);
            return;
        }

        bool accepted = false;
        bool degraded = false;
        try {
            std::lock_guard<std::mutex> guard(queue_mutex_);
            if (state_.load(std::memory_order_relaxed) != SpoolState::kNormal ||
                stop_requested_.load(std::memory_order_relaxed)) {
                degraded = true;
            } else if (queue_.size() >= config_.queue_capacity ||
                       frame.size > config_.queue_bytes - pending_bytes_) {
                // 队列满：丢弃并计数，不阻塞 capture。
            } else {
                queue_.push_back(std::move(queued));
                pending_bytes_ += frame.size;
                accepted = true;
            }
        } catch (...) {
            // 入队分配失败也只丢一帧，不影响 capture。
            accepted = false;
        }
        if (accepted) {
            cv_.notify_one();
            return;
        }
        if (degraded) {
            degraded_drops_.fetch_add(1, std::memory_order_relaxed);
            degraded_drop_bytes_.fetch_add(frame.size, std::memory_order_relaxed);
        } else {
            queue_drops_.fetch_add(1, std::memory_order_relaxed);
            queue_drop_bytes_.fetch_add(frame.size, std::memory_order_relaxed);
        }
    }

    void stop() noexcept override {
        try {
            // 先请求取消可能正在进行的 start() 目录扫描（无需 lifecycle 锁）；
            // stop 随后获取 lifecycle 锁时，扫描会尽快退出，避免停机被长扫描拖住。
            stop_generation_.fetch_add(1, std::memory_order_acq_rel);
            std::lock_guard<std::mutex> lifecycle(lifecycle_mutex_);
            stop_requested_.store(true, std::memory_order_relaxed);
            cv_.notify_all();
            // 无条件 join：worker 可能已因异常退出（running_=false）但 std::thread
            // 仍 joinable；不 join 就再次 start() 会对 joinable thread 赋值而
            // std::terminate。worker 不依赖 lifecycle 锁，持锁 join 安全。
            if (worker_.joinable()) {
                worker_.join();
            }
            // worker 已退出后残留的队列帧不再写盘，计入降级丢弃；正常 stop 路径
            // 的队列已由 worker drain_on_stop() 写盘，此处为空操作。
            drop_pending_queue_as_degraded();
            running_.store(false, std::memory_order_relaxed);
            if (!config_.enabled) {
                state_.store(SpoolState::kDisabled, std::memory_order_relaxed);
            } else if (state_.load(std::memory_order_relaxed) != SpoolState::kUnavailable) {
                // 启动失败（unavailable）保持可见，不被停机覆盖。
                state_.store(SpoolState::kStopped, std::memory_order_relaxed);
            }
            publish();
            log(LogLevel::kDebug, "spool: stopped");
        } catch (...) {
            // 析构/停机路径不因 spool 抛异常。
            (void)0;
        }
    }

    SpoolState state() const noexcept override {
        return state_.load(std::memory_order_relaxed);
    }

private:
    bool prepare_directory(std::string& error) {
        std::error_code ec;
        const fs::path directory(config_.path);
        const bool existed = fs::exists(directory, ec);
        if (ec) {
            error = "cannot stat " + config_.path + ": " + ec.message();
            return false;
        }
        if (!existed) {
            if (!fs::create_directories(directory, ec) || ec) {
                error = "cannot create directory " + config_.path + ": " + ec.message();
                return false;
            }
            // 原始包数据只允许属主访问；已存在的目录不擅自改权限。
            fs::permissions(directory, fs::perms::owner_all,
                            fs::perm_options::replace, ec);
            if (ec) {
                error = "cannot set permissions on " + config_.path + ": " + ec.message();
                return false;
            }
        }
        if (!fs::is_directory(directory, ec) || ec) {
            error = "spool path is not a directory: " + config_.path;
            return false;
        }
        // 目录存在但只读/无权限时，用一次真实建文件探测尽早暴露（root 下 chmod 可能
        // 无效，但只读文件系统/EACCES 等仍会失败）。
        const fs::path probe = directory / (".probe-write-check-" +
                                            std::to_string(::getpid()) + "-" +
                                            std::to_string(static_cast<std::uint64_t>(
                                                wall_micros())));
        const int fd = ::open(probe.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) {
            error = "spool directory is not writable: " + config_.path + " (" +
                    describe_errno(errno) + ")";
            return false;
        }
        ::close(fd);
        fs::remove(probe, ec);
        return true;
    }

    // ---------------------------------------------------------------------
    // FEAT-03 handoff（spool → Suricata sidecar）
    // ---------------------------------------------------------------------

    // 开启 handoff 时创建/校验 ready 目录：与 spool 同文件系统（硬链接）、
    // group=handoff_gid、mode 2770（容器侧可创建/移动 quarantine），并预建
    // quarantine 子目录。新建目录由本模块设置权限；已存在目录不擅自改动。
    bool prepare_handoff_directory(std::string& error) {
        if (!config_.handoff_enabled) {
            return true;
        }
        handoff_dir_ = fs::path(config_.handoff_dir);
        std::error_code ec;
        const bool existed = fs::exists(handoff_dir_, ec);
        if (ec) {
            error = "cannot stat handoff directory " + config_.handoff_dir + ": " + ec.message();
            return false;
        }
        if (!existed) {
            if (!fs::create_directories(handoff_dir_, ec) || ec) {
                error = "cannot create handoff directory " + config_.handoff_dir + ": " +
                        ec.message();
                return false;
            }
            if (::chown(handoff_dir_.c_str(), static_cast<uid_t>(-1),
                        static_cast<gid_t>(config_.handoff_gid)) != 0) {
                error = "cannot set group of handoff directory " + config_.handoff_dir + ": " +
                        describe_errno(errno);
                return false;
            }
            if (::chmod(handoff_dir_.c_str(), 02770) != 0) {
                error = "cannot set permissions of handoff directory " + config_.handoff_dir +
                        ": " + describe_errno(errno);
                return false;
            }
        }
        if (!fs::is_directory(handoff_dir_, ec) || ec) {
            error = "handoff path is not a directory: " + config_.handoff_dir;
            return false;
        }
        if (config_.enabled) {
            std::error_code equivalent_error;
            const bool same_directory =
                fs::equivalent(handoff_dir_, fs::path(config_.path), equivalent_error);
            if (!equivalent_error && same_directory) {
                error = "handoff directory must differ from spool directory";
                return false;
            }
        }
        // 硬链接不跨文件系统：尽早失败并给出可诊断的原因，而不是每个段都 link(EXDEV)。
        struct stat spool_stat {};
        struct stat handoff_stat {};
        if (::stat(config_.path.c_str(), &spool_stat) != 0) {
            error = "cannot stat spool directory " + config_.path + ": " + describe_errno(errno);
            return false;
        }
        if (::stat(handoff_dir_.c_str(), &handoff_stat) != 0) {
            error = "cannot stat handoff directory " + config_.handoff_dir + ": " +
                    describe_errno(errno);
            return false;
        }
        if (spool_stat.st_dev != handoff_stat.st_dev) {
            error = "handoff directory must be on the same filesystem as spool.path "
                    "(hard link required)";
            return false;
        }

        const fs::path quarantine = handoff_dir_ / "quarantine";
        const bool quarantine_existed = fs::exists(quarantine, ec);
        if (ec) {
            error = "cannot stat handoff quarantine " + quarantine.string() + ": " + ec.message();
            return false;
        }
        if (!quarantine_existed) {
            if (!fs::create_directories(quarantine, ec) || ec) {
                error = "cannot create handoff quarantine " + quarantine.string() + ": " +
                        ec.message();
                return false;
            }
            if (::chown(quarantine.c_str(), static_cast<uid_t>(-1),
                        static_cast<gid_t>(config_.handoff_gid)) != 0 ||
                ::chmod(quarantine.c_str(), 02770) != 0) {
                error = "cannot set ownership/permissions of handoff quarantine " +
                        quarantine.string() + ": " + describe_errno(errno);
                return false;
            }
        }
        if (!fs::is_directory(quarantine, ec) || ec) {
            error = "handoff quarantine is not a directory: " + quarantine.string();
            return false;
        }

        // ready 顶层会被 Suricata 逐项当作 pcap 扫描（不递归，也不忽略隐藏文件），
        // 所以可写性用 access() 检查；实际写探针文件放在不被扫描的 quarantine/，
        // 避免探针文件被误当坏 pcap 隔离。
        if (::access(handoff_dir_.c_str(), W_OK | X_OK) != 0) {
            error = "handoff directory is not writable: " + config_.handoff_dir + " (" +
                    describe_errno(errno) + ")";
            return false;
        }
        struct stat ready_perm {};
        if (::stat(handoff_dir_.c_str(), &ready_perm) == 0 &&
            (ready_perm.st_gid != static_cast<gid_t>(config_.handoff_gid) ||
             (ready_perm.st_mode & 0070) != 0070)) {
            log(LogLevel::kWarn,
                "spool: handoff directory " + config_.handoff_dir + " has gid=" +
                    std::to_string(ready_perm.st_gid) + " mode=" +
                    std::to_string(ready_perm.st_mode & 07777) +
                    "; expected gid=" + std::to_string(config_.handoff_gid) +
                    " with group rwx for the sidecar container");
        }

        const fs::path probe =
            quarantine / (".probe-handoff-check-" + std::to_string(::getpid()) + "-" +
                          std::to_string(static_cast<std::uint64_t>(wall_micros())));
        const int fd = ::open(probe.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
        if (fd < 0) {
            error = "handoff quarantine is not writable: " + quarantine.string() + " (" +
                    describe_errno(errno) + ")";
            return false;
        }
        ::close(fd);
        fs::remove(probe, ec);
        return true;
    }

    fs::path handoff_path(const std::string& name) const { return handoff_dir_ / name; }

    // ready 中已有的同名链接必须指向同一个 inode 才算“已交接”；其它同名文件
    // （历史残留/人工文件）不覆盖。
    bool handoff_link_matches(const fs::path& segment, const fs::path& ready) const {
        std::error_code ec;
        if (!fs::exists(ready, ec) || ec) {
            return false;
        }
        std::error_code equivalent_error;
        const bool same = fs::equivalent(segment, ready, equivalent_error);
        return same && !equivalent_error;
    }

    bool ensure_handoff_permissions(const fs::path& path) {
        if (::chown(path.c_str(), static_cast<uid_t>(-1),
                    static_cast<gid_t>(config_.handoff_gid)) != 0) {
            handoff_error("cannot set handoff group on " + path.string() + ": " +
                          describe_errno(errno));
            return false;
        }
        if (::chmod(path.c_str(), 0640) != 0) {
            handoff_error("cannot set handoff mode on " + path.string() + ": " +
                          describe_errno(errno));
            return false;
        }
        return true;
    }

    // 关闭时间 + 严格单调：同一毫秒内完成多个段（测试/极高吞吐）也不会因
    // Suricata 的 `mtime <= last_processed` 比较被永久跳过。纳秒级 +1us 兜底
    // 不会造成可感知的未来时间偏移。
    std::int64_t next_handoff_mtime_ns() {
        std::int64_t candidate = wall_micros() * 1000;
        if (candidate <= last_handoff_mtime_ns_) {
            candidate = last_handoff_mtime_ns_ + 1000;
        }
        last_handoff_mtime_ns_ = candidate;
        return candidate;
    }

    bool apply_handoff(SegmentInfo& info, bool assign_mtime) {
        const fs::path ready = handoff_path(info.path.filename().string());
        if (handoff_link_matches(info.path, ready)) {
            // 链接已存在：不改 mtime（关闭后必须稳定），只修复权限漂移。
            return ensure_handoff_permissions(info.path);
        }
        if (!ensure_handoff_permissions(info.path)) {
            return false;
        }
        if (assign_mtime &&
            !set_segment_mtime(info.path, next_handoff_mtime_ns())) {
            handoff_error("cannot set handoff mtime on " + info.path.string() + ": " +
                          describe_errno(errno));
            return false;
        }
        if (::link(info.path.c_str(), ready.c_str()) != 0) {
            if (errno == EEXIST && handoff_link_matches(info.path, ready)) {
                return true;
            }
            handoff_error("cannot create handoff link " + ready.string() + ": " +
                          describe_errno(errno));
            return false;
        }
        return true;
    }

    std::set<std::string> read_quarantine_names() {
        std::set<std::string> names;
        const fs::path quarantine = handoff_dir_ / "quarantine";
        std::error_code ec;
        fs::directory_iterator iterator(quarantine, ec);
        if (ec) {
            handoff_error("cannot scan handoff quarantine " + quarantine.string() + ": " +
                          ec.message());
            return names;
        }
        for (const fs::directory_entry& entry : iterator) {
            names.insert(entry.path().filename().string());
        }
        return names;
    }

    // 启动对账：
    //  - spool 段存在 → ready 链接缺失则补建（quarantine 中的除外），存在则保留；
    //  - ready 有链接但 spool 已无该段（进程崩溃/外部删除）→ 删除残留链接；
    //  - 不认识的 ready 文件一律不碰；
    //  - quarantine 里的段名（含 .N 后缀）永不重建链接，避免坏文件重放循环。
    void reconcile_handoff() {
        if (!config_.handoff_enabled) {
            return;
        }
        if (start_cancelled()) {
            return;
        }
        const std::set<std::string> quarantined = read_quarantine_names();

        std::set<std::string> spool_names;
        for (const SegmentInfo& info : segments_) {
            spool_names.insert(info.path.filename().string());
        }

        std::size_t ready_files = 0;
        std::size_t stale_removed = 0;
        std::size_t skipped = 0;
        std::error_code ec;
        fs::directory_iterator iterator(handoff_dir_, ec);
        if (ec) {
            handoff_error("cannot scan handoff directory " + handoff_dir_.string() + ": " +
                          ec.message());
            return;
        }
        for (const fs::directory_entry& entry : iterator) {
            if (start_cancelled()) {
                return;
            }
            const std::string name = entry.path().filename().string();
            std::int64_t start_ms = 0;
            std::uint64_t seq = 0;
            bool partial = false;
            std::error_code type_error;
            if (!parse_segment_name(name, start_ms, seq, partial) || partial ||
                !entry.is_regular_file(type_error) || type_error) {
                skipped++;
                continue;
            }
            if (spool_names.find(name) == spool_names.end()) {
                std::error_code remove_error;
                const bool removed = fs::remove(entry.path(), remove_error);
                if (remove_error) {
                    handoff_error("cannot remove stale handoff link " + entry.path().string() +
                                  ": " + remove_error.message());
                } else if (removed) {
                    stale_removed++;
                }
                continue;
            }
            ready_files++;
        }

        std::size_t linked = 0;
        std::size_t kept = 0;
        std::size_t quarantined_skipped = 0;
        for (SegmentInfo& info : segments_) {
            if (start_cancelled()) {
                return;
            }
            const std::string name = info.path.filename().string();
            if (quarantine_contains_name(quarantined, name)) {
                info.linked = true;
                quarantined_skipped++;
                std::error_code remove_error;
                fs::remove(handoff_path(name), remove_error);
                if (remove_error) {
                    handoff_error("cannot remove handoff link for quarantined segment " + name +
                                  ": " + remove_error.message());
                }
                continue;
            }
            const bool existed = handoff_link_matches(info.path, handoff_path(name));
            if (apply_handoff(info, true)) {
                info.linked = true;
                if (existed) {
                    kept++;
                } else {
                    linked++;
                }
            }
        }
        log(LogLevel::kInfo,
            "spool: handoff reconcile segments=" + std::to_string(segments_.size()) +
                " ready=" + std::to_string(ready_files) + " linked=" + std::to_string(linked) +
                " kept=" + std::to_string(kept) + " stale_removed=" +
                std::to_string(stale_removed) + " quarantined=" +
                std::to_string(quarantined_skipped) + " skipped=" + std::to_string(skipped) +
                " errors=" + std::to_string(handoff_errors_));
    }

    // 链接失败的段在周期扫描中重试；已链接的段永不重链（quarantine 语义）。
    void retry_pending_handoff() {
        if (!config_.handoff_enabled) {
            return;
        }
        for (SegmentInfo& info : segments_) {
            if (info.linked) {
                continue;
            }
            if (apply_handoff(info, true)) {
                info.linked = true;
            }
        }
    }

    void handoff_error(const std::string& message) noexcept {
        handoff_errors_++;
        try {
            // 保留最近一条错误供 /api/v1/stats 的 spool.handoff.last_error 展示
            // （API 侧按 512 B 脱敏限长；这里只保存原文，避免在 noexcept 路径
            // 做多余分配之外的复杂处理）。
            last_handoff_error_ = message;
        } catch (...) {
            (void)0;
        }
        if (handoff_limiter_.allow(monotonic_millis())) {
            safe_log(LogLevel::kWarn, "spool: " + message);
        }
    }

    void initialize_budget() {
        std::uint64_t capacity = 0;
        std::uint64_t free_bytes = 0;
        const bool capacity_known = query_capacity_bytes(capacity);
        if (query_free_bytes(free_bytes)) {
            last_free_bytes_ = free_bytes;
        }
        if (!capacity_known || capacity == 0) {
            return;
        }
        // combined watermark：probe（spool + egress cache）最多可占用 容量 - OS 预留；
        // spool 只能取其中的 min(max_bytes, watermark) 份额。cache 份额由 WP3 强制。
        const std::uint64_t reserve = config_.min_free_bytes;
        if (capacity <= reserve) {
            watermark_bytes_ = 0;
            effective_max_bytes_ = 0;
            budget_warnings_++;
            log(LogLevel::kWarn,
                "spool: disk capacity " + std::to_string(capacity) +
                    " B is not above min_free_bytes " + std::to_string(reserve) +
                    " B; spool disabled until free space recovers");
            return;
        }
        watermark_bytes_ = capacity - reserve;
        if (config_.max_bytes > watermark_bytes_) {
            effective_max_bytes_ = watermark_bytes_;
            budget_warnings_++;
            log(LogLevel::kWarn,
                "spool: max_bytes " + std::to_string(config_.max_bytes) +
                    " B exceeds combined watermark " + std::to_string(watermark_bytes_) +
                    " B (capacity - min_free); effective max_bytes=" +
                    std::to_string(effective_max_bytes_));
        }
    }

    bool query_free_bytes(std::uint64_t& free_bytes) {
        if (g_free_override_set.load(std::memory_order_acquire)) {
            free_bytes = g_free_override.load(std::memory_order_relaxed);
            return true;
        }
        struct statvfs info {};
        if (::statvfs(config_.path.c_str(), &info) != 0) {
            return false;
        }
        free_bytes = static_cast<std::uint64_t>(info.f_bavail) *
                     static_cast<std::uint64_t>(info.f_frsize);
        return true;
    }

    bool query_capacity_bytes(std::uint64_t& capacity) {
        if (g_capacity_override_set.load(std::memory_order_acquire)) {
            capacity = g_capacity_override.load(std::memory_order_relaxed);
            return true;
        }
        if (g_free_override_set.load(std::memory_order_acquire)) {
            return false;  // 仅覆盖可用空间时容量未知，不做收紧
        }
        struct statvfs info {};
        if (::statvfs(config_.path.c_str(), &info) != 0) {
            return false;
        }
        capacity = static_cast<std::uint64_t>(info.f_blocks) *
                   static_cast<std::uint64_t>(info.f_frsize);
        return true;
    }

    bool refresh_free_bytes() {
        std::uint64_t free_bytes = 0;
        if (!query_free_bytes(free_bytes)) {
            return false;
        }
        last_free_bytes_ = free_bytes;
        return true;
    }

    // 启动恢复：删除未完成 .part、校验完整段的 pcap 头，按保留策略清理。
    // 不认识的目录项一律保留；完整段从不重写/覆盖。
    bool recover_existing(std::string& error) {
        std::error_code ec;
        fs::directory_iterator iterator(fs::path(config_.path), ec);
        if (ec) {
            error = "cannot scan " + config_.path + ": " + ec.message();
            return false;
        }

        std::vector<ScannedSegment> scanned;
        std::uint64_t max_seq = 0;
        for (const fs::directory_entry& entry : iterator) {
            if (start_cancelled()) {
                error = "spool: start cancelled";
                return false;
            }
            const std::string name = entry.path().filename().string();
            std::int64_t start_ms = 0;
            std::uint64_t seq = 0;
            bool partial = false;
            if (!parse_segment_name(name, start_ms, seq, partial)) {
                startup_files_skipped_++;
                continue;
            }
            std::error_code entry_error;
            if (!entry.is_regular_file(entry_error) || entry_error) {
                startup_files_skipped_++;
                continue;
            }
            if (partial) {
                std::error_code remove_error;
                if (remove_file(entry.path(), remove_error)) {
                    startup_partials_removed_++;
                } else {
                    // 启动恢复时该文件尚未计入 used_bytes_，accounted_bytes 传 0；
                    // 登记后按实际大小计入，避免磁盘占用被低估。
                    retain_orphan_partial(entry.path(), 0);
                    log_rate_limited(LogLevel::kWarn,
                                     "spool: cannot remove partial segment " +
                                         entry.path().string() + ": " +
                                         remove_error.message(),
                                     monotonic_millis());
                }
                continue;
            }
            const std::uintmax_t size = entry.file_size(entry_error);
            if (entry_error || size < kPcapGlobalHeaderBytes || !has_pcap_magic(entry.path())) {
                startup_files_skipped_++;
                continue;
            }
            ScannedSegment item;
            item.info.path = entry.path();
            item.info.start_ms = start_ms;
            item.info.seq = seq;
            item.info.bytes = static_cast<std::uint64_t>(size);
            scanned.push_back(std::move(item));
            max_seq = std::max(max_seq, seq);
        }

        std::sort(scanned.begin(), scanned.end(),
                  [](const ScannedSegment& left, const ScannedSegment& right) {
                      if (left.info.start_ms != right.info.start_ms) {
                          return left.info.start_ms < right.info.start_ms;
                      }
                      return left.info.seq < right.info.seq;
                  });

        for (const ScannedSegment& item : scanned) {
            if (start_cancelled()) {
                error = "spool: start cancelled";
                return false;
            }
            segments_.push_back(item.info);
            used_bytes_ += item.info.bytes;
        }
        next_seq_ = max_seq + 1;
        evict_segments(wall_millis());
        if (startup_partials_removed_ > 0 || startup_files_skipped_ > 0 ||
            !segments_.empty()) {
            log(LogLevel::kInfo,
                "spool: startup recovery segments=" + std::to_string(segments_.size()) +
                    " partials_removed=" + std::to_string(startup_partials_removed_) +
                    " skipped=" + std::to_string(startup_files_skipped_) +
                    " used_bytes=" + std::to_string(used_bytes_));
        }
        return true;
    }

    void worker_main() noexcept {
        try {
            worker_loop();
        } catch (const std::exception& ex) {
            try {
                safe_log(LogLevel::kError,
                         std::string("spool: worker aborted: ") + ex.what());
            } catch (...) {
                (void)0;
            }
        } catch (...) {
            try {
                safe_log(LogLevel::kError, "spool: worker aborted: unknown exception");
            } catch (...) {
                (void)0;
            }
        }
        try {
            finalize_active_segment();
        } catch (...) {
            (void)0;
        }
        running_.store(false, std::memory_order_release);
        state_.store(config_.enabled ? SpoolState::kStopped : SpoolState::kDisabled,
                     std::memory_order_relaxed);
        publish();
    }

    void worker_loop() {
        std::vector<QueuedFrame> batch;
        batch.reserve(kBatchMaxFrames);
        while (true) {
            if (g_worker_abort.load(std::memory_order_relaxed)) {
                // 测试注入：模拟 worker 内部异常退出（running_ 由 worker_main 置 false，
                // 但 std::thread 仍 joinable）。
                throw std::runtime_error("spool: test-injected worker abort");
            }
            bool stopping = false;
            {
                std::unique_lock<std::mutex> lock(queue_mutex_);
                cv_.wait_for(lock, kWorkerWaitInterval, [this]() {
                    return stop_requested_.load(std::memory_order_relaxed) ||
                           (!queue_.empty() &&
                            !g_writer_stall.load(std::memory_order_relaxed));
                });
                stopping = stop_requested_.load(std::memory_order_relaxed);
            }

            if (stopping) {
                drain_on_stop(batch);
                return;
            }

            const std::int64_t now_mono = monotonic_millis();
            maintenance(now_mono);
            if (g_writer_stall.load(std::memory_order_relaxed)) {
                publish();
                continue;
            }
            pop_batch(batch);
            if (!batch.empty()) {
                write_batch(batch, now_mono, wall_millis());
            }
            publish();
        }
    }

    void maintenance(std::int64_t now_mono) {
        const SpoolState current = state_.load(std::memory_order_relaxed);
        if (current == SpoolState::kDiskLow || current == SpoolState::kWriteError) {
            if (now_mono >= next_recovery_ms_) {
                next_recovery_ms_ = now_mono + config_.recovery_interval_ms;
                attempt_recovery();
            }
            if (now_mono >= next_sweep_ms_) {
                next_sweep_ms_ = now_mono + kSweepIntervalMs;
                retry_orphan_partials();
                retry_pending_handoff();
                retry_orphan_handoff_links();
                refresh_free_bytes();
                evict_segments(wall_millis());
            }
            return;
        }
        if (current != SpoolState::kNormal) {
            return;
        }
        // 空闲时也必须按段存活时间完成轮转：否则 .part 长时间不变成 .pcap，
        // 保留窗口/预算看不到它。worker 每 250 ms 醒来一次，因此延迟有上限。
        if (segment_time_due(now_mono)) {
            rotate_segment();
            if (state_.load(std::memory_order_relaxed) != SpoolState::kNormal) {
                drop_pending_queue_as_degraded();
                return;
            }
            evict_segments(wall_millis());
        }
        if (now_mono < next_sweep_ms_) {
            return;
        }
        next_sweep_ms_ = now_mono + kSweepIntervalMs;
        retry_orphan_partials();
        retry_pending_handoff();
        retry_orphan_handoff_links();
        const bool known = refresh_free_bytes();
        if (known && last_free_bytes_ < config_.min_free_bytes) {
            enter_disk_low();
            return;
        }
        evict_segments(wall_millis());
    }

    void enter_disk_low() {
        state_.store(SpoolState::kDiskLow, std::memory_order_relaxed);
        disk_low_events_++;
        next_recovery_ms_ = monotonic_millis() + config_.recovery_interval_ms;
        drop_pending_queue_as_degraded();
        log(LogLevel::kWarn,
            "spool: free space " + std::to_string(last_free_bytes_) +
                " B below min_free_bytes " + std::to_string(config_.min_free_bytes) +
                " B; pausing spool (capture continues)");
    }

    void attempt_recovery() {
        const SpoolState current = state_.load(std::memory_order_relaxed);
        if (current == SpoolState::kDiskLow) {
            if (effective_max_bytes_ == 0) {
                return;  // 容量不大于 OS 预留，恢复窗口不存在
            }
            if (!refresh_free_bytes()) {
                return;
            }
            if (last_free_bytes_ < config_.min_free_bytes) {
                return;
            }
            state_.store(SpoolState::kNormal, std::memory_order_relaxed);
            disk_recovered_events_++;
            log(LogLevel::kInfo,
                "spool: free space recovered (" + std::to_string(last_free_bytes_) +
                    " B); resuming");
            return;
        }
        if (current != SpoolState::kWriteError) {
            return;
        }
        if (!refresh_free_bytes()) {
            return;
        }
        if (last_free_bytes_ < config_.min_free_bytes) {
            state_.store(SpoolState::kDiskLow, std::memory_order_relaxed);
            disk_low_events_++;
            log(LogLevel::kWarn,
                "spool: write retry found free space below min_free_bytes; entering disk_low");
            return;
        }
        if (open_segment(wall_millis())) {
            state_.store(SpoolState::kNormal, std::memory_order_relaxed);
            disk_recovered_events_++;
            log(LogLevel::kInfo, "spool: write recovered; resuming");
        }
    }

    void pop_batch(std::vector<QueuedFrame>& out) {
        out.clear();
        std::lock_guard<std::mutex> guard(queue_mutex_);
        while (!queue_.empty() && out.size() < kBatchMaxFrames) {
            const std::size_t bytes = queue_.front().data.size();
            out.push_back(std::move(queue_.front()));
            pending_bytes_ -= bytes;
            queue_.pop_front();
        }
    }

    void drop_pending_queue_as_degraded() {
        std::size_t frames = 0;
        std::uint64_t bytes = 0;
        {
            std::lock_guard<std::mutex> guard(queue_mutex_);
            while (!queue_.empty()) {
                bytes += queue_.front().data.size();
                queue_.pop_front();
                ++frames;
            }
            pending_bytes_ = 0;
        }
        if (frames > 0) {
            degraded_drops_.fetch_add(frames, std::memory_order_relaxed);
            degraded_drop_bytes_.fetch_add(bytes, std::memory_order_relaxed);
        }
    }

    static void drop_batch_as_degraded(std::vector<QueuedFrame>& batch, std::size_t from,
                                       std::atomic<std::uint64_t>& frames,
                                       std::atomic<std::uint64_t>& bytes) noexcept {
        std::uint64_t dropped = 0;
        std::uint64_t dropped_bytes = 0;
        for (std::size_t index = from; index < batch.size(); ++index) {
            dropped++;
            dropped_bytes += batch[index].data.size();
        }
        frames.fetch_add(dropped, std::memory_order_relaxed);
        bytes.fetch_add(dropped_bytes, std::memory_order_relaxed);
        batch.clear();
    }

    bool open_segment(std::int64_t wall_ms) {
        const std::uint64_t seq = next_seq_;
        const fs::path partial_path =
            fs::path(config_.path) / spool_testing::segment_file_name(wall_ms, seq, true);
        const fs::path final_path =
            fs::path(config_.path) / spool_testing::segment_file_name(wall_ms, seq, false);

        int fd = -1;
        if (g_write_fault.load(std::memory_order_relaxed) == 1) {
            errno = EACCES;
        } else {
            fd = ::open(partial_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        }
        if (fd < 0) {
            const int error = errno;
            write_errors_++;
            log_rate_limited(LogLevel::kError,
                             "spool: cannot create segment " + partial_path.string() + ": " +
                                 describe_errno(error),
                             monotonic_millis());
            return false;
        }

        const auto header = make_pcap_global_header();
        bool short_seen = false;
        if (!write_all(fd, header.data(), header.size(), short_seen)) {
            const int error = errno;
            ::close(fd);
            std::error_code remove_error;
            if (!remove_file(partial_path, remove_error)) {
                retain_orphan_partial(partial_path, 0);
            }
            write_errors_++;
            log_rate_limited(LogLevel::kError,
                             "spool: cannot write pcap header to " + partial_path.string() +
                                 ": " + describe_errno(error),
                             monotonic_millis());
            return false;
        }
        if (short_seen) {
            short_writes_++;
        }

        next_seq_++;
        fd_ = fd;
        active_path_ = partial_path;
        active_final_path_ = final_path;
        active_seq_ = seq;
        active_start_ms_ = wall_ms;
        active_start_mono_ms_ = monotonic_millis();
        active_bytes_ = header.size();
        active_frames_ = 0;
        active_payload_bytes_ = 0;
        used_bytes_ += header.size();
        return true;
    }

    bool write_record(const QueuedFrame& frame) {
        std::array<std::uint8_t, kPcapRecordHeaderBytes> header{};
        const std::int64_t wall_us = frame.wall_us > 0 ? frame.wall_us : wall_micros();
        const std::uint32_t seconds =
            static_cast<std::uint32_t>(static_cast<std::uint64_t>(wall_us) / 1000000ULL);
        const std::uint32_t micros =
            static_cast<std::uint32_t>(static_cast<std::uint64_t>(wall_us) % 1000000ULL);
        const std::uint32_t length = static_cast<std::uint32_t>(frame.data.size());
        put_le32(header.data() + 0, seconds);
        put_le32(header.data() + 4, micros);
        put_le32(header.data() + 8, length);
        put_le32(header.data() + 12, length);

        bool short_seen = false;
        if (!write_all(fd_, header.data(), header.size(), short_seen) ||
            !write_all(fd_, frame.data.data(), frame.data.size(), short_seen)) {
            const int error = errno;
            write_errors_++;
            log_rate_limited(LogLevel::kError,
                             "spool: write failed (" + describe_errno(error) +
                                 "); discarding active segment, capture continues",
                             monotonic_millis());
            discard_active_segment();
            return false;
        }
        if (short_seen) {
            short_writes_++;
        }
        const std::uint64_t record_bytes =
            static_cast<std::uint64_t>(header.size() + frame.data.size());
        active_bytes_ += record_bytes;
        active_frames_++;
        active_payload_bytes_ += static_cast<std::uint64_t>(frame.data.size());
        used_bytes_ += record_bytes;
        return true;
    }

    void write_batch(std::vector<QueuedFrame>& batch, std::int64_t now_mono,
                     std::int64_t now_wall_ms) {
        for (std::size_t index = 0; index < batch.size(); ++index) {
            if (state_.load(std::memory_order_relaxed) != SpoolState::kNormal) {
                drop_batch_as_degraded(batch, index, degraded_drops_, degraded_drop_bytes_);
                return;
            }
            if (fd_ < 0 && !open_segment(now_wall_ms)) {
                state_.store(SpoolState::kWriteError, std::memory_order_relaxed);
                next_recovery_ms_ = monotonic_millis() + config_.recovery_interval_ms;
                drop_batch_as_degraded(batch, index, degraded_drops_, degraded_drop_bytes_);
                // 降级期间不再写队列旧帧，立即计入丢弃，避免它们滞留到停机才可见。
                drop_pending_queue_as_degraded();
                return;
            }
            if (!write_record(batch[index])) {
                state_.store(SpoolState::kWriteError, std::memory_order_relaxed);
                next_recovery_ms_ = monotonic_millis() + config_.recovery_interval_ms;
                drop_batch_as_degraded(batch, index, degraded_drops_, degraded_drop_bytes_);
                drop_pending_queue_as_degraded();
                return;
            }
            // 成功计数只在段完成（fsync + close + rename）时提交，见 rotate_segment()。
            const bool size_due = active_bytes_ >= config_.segment_bytes;
            if (size_due || segment_time_due(now_mono)) {
                rotate_segment();
                if (state_.load(std::memory_order_relaxed) != SpoolState::kNormal) {
                    drop_batch_as_degraded(batch, index + 1, degraded_drops_,
                                           degraded_drop_bytes_);
                    drop_pending_queue_as_degraded();
                    return;
                }
                evict_segments(wall_millis());
            }
        }
        batch.clear();
    }

    bool segment_time_due(std::int64_t now_mono) const noexcept {
        return fd_ >= 0 && now_mono >= active_start_mono_ms_ &&
               static_cast<std::uint64_t>(now_mono - active_start_mono_ms_) >=
                   config_.segment_interval_ms;
    }

    void enter_write_error() {
        state_.store(SpoolState::kWriteError, std::memory_order_relaxed);
        next_recovery_ms_ = monotonic_millis() + config_.recovery_interval_ms;
    }

    void rotate_segment() {
        if (fd_ < 0) {
            return;
        }
        const std::uint64_t segment_size = active_bytes_;
        const std::int64_t segment_start_ms = active_start_ms_;
        const std::uint64_t segment_seq = active_seq_;
        const fs::path partial_path = active_path_;
        const fs::path final_path = active_final_path_;

        if (!fsync_segment(fd_)) {
            const int error = errno;
            fsync_errors_++;
            write_errors_++;
            log_rate_limited(LogLevel::kError,
                             "spool: fsync failed on " + partial_path.string() + " (" +
                                 describe_errno(error) + "); discarding active segment",
                             monotonic_millis());
            discard_active_segment();
            enter_write_error();
            return;
        }
        if (!close_segment(fd_)) {
            const int error = errno;
            write_errors_++;
            log_rate_limited(LogLevel::kError,
                             "spool: close failed on " + partial_path.string() + " (" +
                                 describe_errno(error) + "); discarding active segment",
                             monotonic_millis());
            fd_ = -1;  // close_segment 已真实关闭，避免二次 close
            discard_active_segment();
            enter_write_error();
            return;
        }
        fd_ = -1;
        std::error_code rename_error;
        if (!rename_segment(partial_path, final_path, rename_error)) {
            write_errors_++;
            log_rate_limited(LogLevel::kError,
                             "spool: cannot complete segment " + final_path.string() + ": " +
                                 rename_error.message() + "; discarding active segment",
                             monotonic_millis());
            discard_active_segment();
            enter_write_error();
            return;
        }
        SegmentInfo info;
        info.path = final_path;
        info.start_ms = segment_start_ms;
        info.seq = segment_seq;
        info.bytes = segment_size;
        if (config_.handoff_enabled) {
            // 链接失败不回滚段：spool 段仍有效，sweep 中按 retry_pending_handoff() 重试。
            info.linked = apply_handoff(info, true);
        }
        segments_.push_back(std::move(info));
        segments_completed_++;
        // 段已 fsync 并 rename 成 .pcap：此时才把这些记录计入成功写入。
        frames_written_ += active_frames_;
        bytes_written_ += active_payload_bytes_;
        reset_active_segment();
    }

    void reset_active_segment() noexcept {
        active_bytes_ = 0;
        active_frames_ = 0;
        active_payload_bytes_ = 0;
        active_start_ms_ = 0;
        active_start_mono_ms_ = 0;
        active_seq_ = 0;
        active_path_.clear();
        active_final_path_.clear();
    }

    // used_bytes_ 只减真实计入过的字节；夹到 0 防止任何异常路径产生无符号回绕。
    void release_used_bytes(std::uint64_t bytes) noexcept {
        used_bytes_ = bytes <= used_bytes_ ? used_bytes_ - bytes : 0;
    }

    // 丢弃当前段：磁盘字节从 used_bytes_ 回退（删不掉则继续计入并登记重试），
    // 段内已经“写出”但未完成的记录计入 degraded_drops/degraded_drop_bytes，
    // 保证成功计数与丢弃计数可对账。
    void discard_active_segment() {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        if (!active_path_.empty()) {
            std::error_code remove_error;
            if (remove_file(active_path_, remove_error)) {
                release_used_bytes(active_bytes_);
            } else {
                retain_orphan_partial(active_path_, active_bytes_);
                log_rate_limited(LogLevel::kWarn,
                                 "spool: cannot remove partial segment " +
                                     active_path_.string() + ": " +
                                     remove_error.message() +
                                     "; keeping its bytes in used_bytes and retrying",
                                 monotonic_millis());
            }
        } else {
            release_used_bytes(active_bytes_);
        }
        const std::uint64_t lost_frames = active_frames_;
        const std::uint64_t lost_bytes = active_payload_bytes_;
        reset_active_segment();
        if (lost_frames > 0) {
            degraded_drops_.fetch_add(lost_frames, std::memory_order_relaxed);
            degraded_drop_bytes_.fetch_add(lost_bytes, std::memory_order_relaxed);
        }
    }

    // .part 删除失败时继续计入 used_bytes_：按实际文件大小修正（写失败可能留下
    // 半条记录），并等待周期扫描重试删除；只有删除成功才释放字节。
    // accounted_bytes 是调用方已经计入 used_bytes_ 的本段字节数：
    // 丢弃活动段时传 active_bytes_（已计入），启动恢复/建段失败时传 0（未计入）。
    void retain_orphan_partial(const fs::path& path, std::uint64_t accounted_bytes) {
        std::error_code size_error;
        const std::uintmax_t actual_size = fs::file_size(path, size_error);
        const std::uint64_t bytes =
            size_error ? accounted_bytes : static_cast<std::uint64_t>(actual_size);
        if (bytes >= accounted_bytes) {
            used_bytes_ += bytes - accounted_bytes;
        } else {
            release_used_bytes(accounted_bytes - bytes);
        }
        orphan_partials_.push_back(OrphanPartial{path, bytes});
        write_errors_++;
    }

    void retry_orphan_partials() {
        if (orphan_partials_.empty()) {
            return;
        }
        for (auto it = orphan_partials_.begin(); it != orphan_partials_.end();) {
            std::error_code ec;
            if (!remove_file(it->path, ec)) {
                ++it;
                continue;
            }
            release_used_bytes(it->bytes);
            log_rate_limited(LogLevel::kInfo,
                             "spool: removed residual partial " + it->path.string() +
                                 " bytes=" + std::to_string(it->bytes),
                             monotonic_millis());
            it = orphan_partials_.erase(it);
        }
    }

    // 段已删除、ready 链接删除失败的残留：链接消失前继续占磁盘，删除成功后才
    // 释放 used_bytes_（重启时 reconcile 也会清理这类无主链接）。
    void retry_orphan_handoff_links() {
        if (orphan_handoff_links_.empty()) {
            return;
        }
        for (auto it = orphan_handoff_links_.begin(); it != orphan_handoff_links_.end();) {
            std::error_code ec;
            if (!remove_file(it->path, ec)) {
                ++it;
                continue;
            }
            release_used_bytes(it->bytes);
            log_rate_limited(LogLevel::kInfo,
                             "spool: removed orphan handoff link " + it->path.string() +
                                 " bytes=" + std::to_string(it->bytes),
                             monotonic_millis());
            it = orphan_handoff_links_.erase(it);
        }
    }

    void evict_segments(std::int64_t now_wall_ms) {
        while (!segments_.empty()) {
            const SegmentInfo& oldest = segments_.front();
            const bool expired =
                now_wall_ms > oldest.start_ms &&
                static_cast<std::uint64_t>(now_wall_ms - oldest.start_ms) >=
                    config_.retention_ms;
            const bool over_budget = used_bytes_ > effective_max_bytes_;
            if (!expired && !over_budget) {
                return;
            }
            const std::uint64_t bytes = oldest.bytes;
            const std::uint64_t seq = oldest.seq;
            const fs::path ready =
                config_.handoff_enabled
                    ? handoff_path(oldest.path.filename().string())
                    : fs::path();
            std::error_code remove_error;
            // 顺序：先删 spool 段，成功后再删 ready 硬链接。段删除失败时链接保持
            // 完整，linked_segments/pending_links 与磁盘真实状态一致；段删除成功
            // 而链接删除失败时，链接作为 orphan 继续计入 used_bytes_ 并周期重试，
            // 避免预算记账低估真实占用。
            if (!remove_file(oldest.path, remove_error)) {
                write_errors_++;
                log_rate_limited(LogLevel::kError,
                                 "spool: cannot evict segment " + oldest.path.string() + ": " +
                                     remove_error.message(),
                                 monotonic_millis());
                return;  // 下轮再试，避免忙循环
            }
            bool link_removed = true;
            if (config_.handoff_enabled) {
                std::error_code link_error;
                if (!remove_file(ready, link_error)) {
                    link_removed = false;
                    handoff_error("cannot remove handoff link " + ready.string() + ": " +
                                  link_error.message() + "; will retry");
                    orphan_handoff_links_.push_back(OrphanHandoffLink{ready, bytes});
                }
            }
            if (link_removed) {
                release_used_bytes(bytes);
            }
            const char* reason = expired ? "retention" : "budget";
            if (expired) {
                segments_evicted_retention_++;
                bytes_evicted_retention_ += bytes;
            } else {
                segments_evicted_budget_++;
                bytes_evicted_budget_ += bytes;
            }
            log_rate_limited(LogLevel::kInfo,
                             std::string("spool: evicted segment seq=") +
                                 std::to_string(seq) + " bytes=" + std::to_string(bytes) +
                                 " reason=" + reason,
                             monotonic_millis());
            segments_.pop_front();
        }
    }

    void drain_on_stop(std::vector<QueuedFrame>& batch) {
        while (state_.load(std::memory_order_relaxed) == SpoolState::kNormal) {
            pop_batch(batch);
            if (batch.empty()) {
                break;
            }
            write_batch(batch, monotonic_millis(), wall_millis());
        }
        drop_pending_queue_as_degraded();
        finalize_active_segment();
    }

    void finalize_active_segment() {
        if (fd_ < 0) {
            return;
        }
        rotate_segment();
    }

    void publish() noexcept {
        SpoolGauges gauges;
        gauges.enabled = config_.enabled;
        gauges.running = running_.load(std::memory_order_relaxed);
        gauges.state = state_.load(std::memory_order_relaxed);
        gauges.frames_written = frames_written_;
        gauges.bytes_written = bytes_written_;
        gauges.queue_drops = queue_drops_.load(std::memory_order_relaxed);
        gauges.queue_drop_bytes = queue_drop_bytes_.load(std::memory_order_relaxed);
        gauges.degraded_drops = degraded_drops_.load(std::memory_order_relaxed);
        gauges.degraded_drop_bytes = degraded_drop_bytes_.load(std::memory_order_relaxed);
        gauges.write_errors = write_errors_;
        gauges.short_writes = short_writes_;
        gauges.fsync_errors = fsync_errors_;
        gauges.segments_completed = segments_completed_;
        gauges.segments_evicted_budget = segments_evicted_budget_;
        gauges.segments_evicted_retention = segments_evicted_retention_;
        gauges.bytes_evicted_budget = bytes_evicted_budget_;
        gauges.bytes_evicted_retention = bytes_evicted_retention_;
        gauges.startup_partials_removed = startup_partials_removed_;
        gauges.startup_files_skipped = startup_files_skipped_;
        gauges.disk_low_events = disk_low_events_;
        gauges.disk_recovered_events = disk_recovered_events_;
        gauges.budget_warnings = budget_warnings_;
        gauges.used_bytes = used_bytes_;
        gauges.max_bytes = effective_max_bytes_;
        gauges.watermark_bytes = watermark_bytes_;
        gauges.segment_bytes = config_.segment_bytes;
        gauges.retention_ms = config_.retention_ms;
        gauges.segment_count = segments_.size();
        gauges.current_segment_bytes = active_bytes_;
        gauges.current_segment_started_ms = fd_ >= 0 ? active_start_ms_ : 0;
        gauges.oldest_segment_started_ms = segments_.empty() ? 0 : segments_.front().start_ms;
        gauges.free_bytes = last_free_bytes_;
        gauges.min_free_bytes = config_.min_free_bytes;
        // FEAT-03 handoff gauge（FEAT-06b 暴露）。linked/pending 只统计完整段；
        // 淘汰后段从 segments_ 移除，计数同步下降。errors 是进程启动以来的累计值。
        gauges.handoff_enabled = config_.handoff_enabled;
        try {
            gauges.handoff_dir = sanitize_utf8(config_.handoff_dir, kMaxHandoffPathBytes);
            if (config_.handoff_enabled) {
                std::uint64_t linked = 0;
                std::uint64_t pending = 0;
                for (const SegmentInfo& info : segments_) {
                    if (info.linked) {
                        ++linked;
                    } else {
                        ++pending;
                    }
                }
                gauges.handoff_linked_segments = linked;
                gauges.handoff_pending_links = pending;
                gauges.handoff_errors = handoff_errors_;
                gauges.handoff_last_error =
                    sanitize_utf8(last_handoff_error_, kMaxHandoffErrorBytes);
            }
        } catch (...) {
            // 脱敏/拷贝失败只丢失 handoff gauge，不影响 spool 状态与计数。
            (void)0;
        }
        try {
            std::lock_guard<std::mutex> guard(queue_mutex_);
            gauges.queue_depth = static_cast<std::uint64_t>(queue_.size());
            gauges.queue_bytes = pending_bytes_;
        } catch (...) {
            (void)0;
        }
        stats_.on_spool_gauges(gauges);
    }

    void log(LogLevel level, const std::string& message) noexcept { safe_log(level, message); }

    void safe_log(LogLevel level, const std::string& message) noexcept {
        try {
            logger_.log(level, message);
        } catch (...) {
            (void)0;
        }
    }

    void log_rate_limited(LogLevel level, const std::string& message,
                          std::int64_t now_ms) noexcept {
        if (!log_limiter_.allow(now_ms)) {
            return;
        }
        safe_log(level, message);
    }

    SpoolConfig config_;
    ILogger& logger_;
    IStats& stats_;

    std::mutex lifecycle_mutex_;
    std::thread worker_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
    std::atomic<SpoolState> state_{SpoolState::kDisabled};
    // stop() 在取 lifecycle 锁前递增；start_impl 记录进入时的值，扫描期间发现
    // 变化即取消本次启动（避免停机等待整个目录扫描）。
    std::atomic<std::uint64_t> stop_generation_{0};
    std::uint64_t start_generation_ = 0;

    std::mutex queue_mutex_;
    std::condition_variable cv_;
    std::deque<QueuedFrame> queue_;
    std::uint64_t pending_bytes_ = 0;

    // capture 线程累加，worker 发布。
    std::atomic<std::uint64_t> queue_drops_{0};
    std::atomic<std::uint64_t> queue_drop_bytes_{0};
    std::atomic<std::uint64_t> degraded_drops_{0};
    std::atomic<std::uint64_t> degraded_drop_bytes_{0};

    // 仅 worker 线程（或 start 前 / stop join 后）访问。
    std::uint64_t frames_written_ = 0;
    std::uint64_t bytes_written_ = 0;
    std::uint64_t write_errors_ = 0;
    std::uint64_t short_writes_ = 0;
    std::uint64_t fsync_errors_ = 0;
    std::uint64_t segments_completed_ = 0;
    std::uint64_t segments_evicted_budget_ = 0;
    std::uint64_t segments_evicted_retention_ = 0;
    std::uint64_t bytes_evicted_budget_ = 0;
    std::uint64_t bytes_evicted_retention_ = 0;
    std::uint64_t startup_partials_removed_ = 0;
    std::uint64_t startup_files_skipped_ = 0;
    std::uint64_t disk_low_events_ = 0;
    std::uint64_t disk_recovered_events_ = 0;
    std::uint64_t budget_warnings_ = 0;
    std::uint64_t used_bytes_ = 0;
    std::uint64_t effective_max_bytes_ = 0;
    std::uint64_t watermark_bytes_ = 0;
    std::uint64_t last_free_bytes_ = 0;
    std::uint64_t next_seq_ = 1;
    std::int64_t next_sweep_ms_ = 0;
    std::int64_t next_recovery_ms_ = 0;
    LogLimiter log_limiter_;

    // FEAT-03 handoff 状态（仅 worker 线程或 start 前 / stop join 后访问）。
    fs::path handoff_dir_;
    std::int64_t last_handoff_mtime_ns_ = 0;
    std::uint64_t handoff_errors_ = 0;
    std::string last_handoff_error_;
    LogLimiter handoff_limiter_;

    std::deque<SegmentInfo> segments_;
    std::vector<OrphanPartial> orphan_partials_;
    std::vector<OrphanHandoffLink> orphan_handoff_links_;

    // 当前写入段。段内记录只有 fsync+close+rename 成功后才提交到 frames_written_/
    // bytes_written_；段被丢弃时这些记录转入 degraded_drops_/degraded_drop_bytes_。
    int fd_ = -1;
    fs::path active_path_;
    fs::path active_final_path_;
    std::uint64_t active_seq_ = 0;
    std::int64_t active_start_ms_ = 0;
    std::int64_t active_start_mono_ms_ = 0;
    std::uint64_t active_bytes_ = 0;
    std::uint64_t active_frames_ = 0;
    std::uint64_t active_payload_bytes_ = 0;
};

}  // namespace

std::unique_ptr<ISpool> create_spool(const SpoolConfig& config, ILogger& logger, IStats& stats,
                                     std::string& error) {
    if (!valid_config(config, error)) {
        return nullptr;
    }
    try {
        return std::make_unique<Spool>(config, logger, stats);
    } catch (const std::exception& ex) {
        error = std::string("cannot create spool: ") + ex.what();
        return nullptr;
    }
}

namespace spool_testing {

void set_monotonic_clock(MonotonicClock clock) noexcept {
    g_monotonic_clock.store(clock, std::memory_order_release);
}

void set_wall_clock(WallClock clock) noexcept {
    g_wall_clock.store(clock, std::memory_order_release);
}

void set_write_fault(unsigned mode) noexcept {
    g_short_injected.store(false, std::memory_order_relaxed);
    g_write_fault.store(mode, std::memory_order_relaxed);
}

void set_remove_fail(bool fail) noexcept {
    g_remove_fail.store(fail, std::memory_order_relaxed);
}

void set_writer_stall(bool stalled) noexcept {
    g_writer_stall.store(stalled, std::memory_order_relaxed);
}

void set_worker_abort(bool abort) noexcept {
    g_worker_abort.store(abort, std::memory_order_relaxed);
}

void set_free_bytes_override(std::uint64_t bytes) noexcept {
    g_free_override.store(bytes, std::memory_order_relaxed);
    g_free_override_set.store(true, std::memory_order_release);
}

void clear_free_bytes_override() noexcept {
    g_free_override_set.store(false, std::memory_order_relaxed);
}

void set_capacity_bytes_override(std::uint64_t bytes) noexcept {
    g_capacity_override.store(bytes, std::memory_order_relaxed);
    g_capacity_override_set.store(true, std::memory_order_release);
}

void clear_capacity_bytes_override() noexcept {
    g_capacity_override_set.store(false, std::memory_order_relaxed);
}

std::string segment_file_name(std::int64_t start_ms, std::uint64_t seq, bool partial) {
    std::string name = "spool-";
    name += std::to_string(start_ms > 0 ? static_cast<std::uint64_t>(start_ms) : 0);
    name += '-';
    name += std::to_string(seq);
    name += ".pcap";
    if (partial) {
        name += ".part";
    }
    return name;
}

}  // namespace spool_testing

}  // namespace probe
