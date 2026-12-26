// spool 模块单元测试（FEAT-02 / issue #68）。
//
// 覆盖：pcap 写入与按大小/时间轮转（含空闲时间轮转）、保留窗口与预算淘汰、
// 队列溢出（帧数 + 字节双上限，不阻塞 capture）、写/close/rename/fsync 失败降级
// 与成功/丢弃计数对账、运行期权限（EACCES）失败与恢复、.part 残留删除重试、
// 启动恢复（.part 清理/保留策略/预算 0 清理/不覆盖已有段）、目录不可用、
// disabled 语义、直接调用模块的范围校验与指标计数。
// 所有构建/测试走 GitHub Actions，本地不编译。

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

#include "probe/spool.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"

#include "../../../src/modules/spool/spool_testing.hpp"

namespace {

namespace fs = std::filesystem;

constexpr std::size_t kPcapGlobalHeaderBytes = 24;
constexpr std::size_t kPcapRecordHeaderBytes = 16;
constexpr std::size_t kMinSegmentBytes = 65536;
constexpr std::uint64_t kMinMaxBytes = 1048576;

int g_failures = 0;

void report_failure(const char* file, int line, const std::string& message) {
    std::printf("FAIL %s:%d: %s\n", file, line, message.c_str());
    ++g_failures;
}

#define CHECK_TRUE(expr)                                                       \
    do {                                                                       \
        if (!(expr)) {                                                         \
            report_failure(__FILE__, __LINE__, "expected true: " #expr);       \
        }                                                                      \
    } while (false)

#define CHECK_FALSE(expr)                                                      \
    do {                                                                       \
        if ((expr)) {                                                          \
            report_failure(__FILE__, __LINE__, "expected false: " #expr);      \
        }                                                                      \
    } while (false)

#define CHECK_EQ(actual, expected)                                             \
    do {                                                                       \
        const auto actual_value = (actual);                                    \
        const auto expected_value = (expected);                                \
        if (!(actual_value == expected_value)) {                               \
            report_failure(__FILE__, __LINE__,                                 \
                           std::string("expected ") + #actual + " == " + #expected); \
        }                                                                      \
    } while (false)

class NullLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string&) override {}
};

// handoff 失败路径需要断言“有诊断日志”，且 Fixture 用例共用同一实现。
class RecordingLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string& message) override {
        try {
            std::lock_guard<std::mutex> guard(mutex_);
            messages_.push_back(message);
        } catch (...) {
            (void)0;
        }
    }

    bool has(const std::string& needle) const {
        std::lock_guard<std::mutex> guard(mutex_);
        for (const std::string& message : messages_) {
            if (message.find(needle) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

private:
    mutable std::mutex mutex_;
    std::vector<std::string> messages_;
};

class FakeStats final : public probe::IStats {
public:
    void on_captured(std::size_t) noexcept override {}
    void on_matched(std::size_t) noexcept override {}
    void on_filtered_out(std::size_t) noexcept override {}
    void on_accepted(std::size_t) noexcept override {}
    void on_queue_drop(std::size_t) noexcept override {}
    void on_all_down_drop(std::size_t) noexcept override {}
    void on_sent(probe::Engine, std::size_t) noexcept override {}
    void on_send_error(probe::Engine, std::size_t) noexcept override {}
    void on_mtu_error(probe::Engine, std::size_t) noexcept override {}
    void on_unavailable_drop(probe::Engine, std::size_t) noexcept override {}

    void on_spool_gauges(const probe::SpoolGauges& gauges) noexcept override {
        try {
            std::lock_guard<std::mutex> guard(mutex_);
            spool_ = gauges;
        } catch (...) {
            (void)0;
        }
    }

    probe::SpoolGauges spool() const {
        std::lock_guard<std::mutex> guard(mutex_);
        return spool_;
    }

    probe::StatsSnapshot snapshot() const override {
        probe::StatsSnapshot out;
        out.spool = spool();
        return out;
    }
    probe::OpResult start_sampling() override { return probe::OpResult::success(); }
    void stop_sampling() override {}

private:
    mutable std::mutex mutex_;
    probe::SpoolGauges spool_;
};

// worker 线程会并发读取注入时钟，测试侧用原子量推进，避免数据竞争。
std::atomic<std::int64_t> g_wall_us{1700000000000000};
std::atomic<std::int64_t> g_mono_ms{1000};

std::int64_t fake_wall_clock() {
    return g_wall_us.load(std::memory_order_relaxed);
}

std::int64_t fake_monotonic_clock() {
    return g_mono_ms.load(std::memory_order_relaxed);
}

void reset_test_environment() {
    probe::spool_testing::set_monotonic_clock(nullptr);
    probe::spool_testing::set_wall_clock(nullptr);
    probe::spool_testing::set_write_fault(0);
    probe::spool_testing::set_remove_fail(false);
    probe::spool_testing::set_writer_stall(false);
    probe::spool_testing::set_worker_abort(false);
    probe::spool_testing::clear_free_bytes_override();
    probe::spool_testing::clear_capacity_bytes_override();
    g_wall_us.store(1700000000000000, std::memory_order_relaxed);
    g_mono_ms.store(1000, std::memory_order_relaxed);
}

std::string unique_temp_name(const char* label) {
    static std::atomic<unsigned> counter{0};
    return std::string("probe-spool-test-") + label + "-" +
           std::to_string(static_cast<long long>(::getpid())) + "-" +
           std::to_string(counter.fetch_add(1));
}

fs::path make_temp_dir(const char* label) {
    const fs::path path = fs::temp_directory_path() / unique_temp_name(label);
    std::error_code ec;
    fs::remove_all(path, ec);
    fs::create_directories(path, ec);
    return path;
}

void remove_temp_dir(const fs::path& path) {
    std::error_code ec;
    fs::remove_all(path, ec);
}

// 配置必须落在框架配置层允许的范围内（模块校验与 --check-config 一致）。
probe::SpoolConfig base_config(const fs::path& directory) {
    probe::SpoolConfig config;
    config.enabled = true;
    config.path = directory.string();
    config.max_bytes = kMinMaxBytes;
    config.segment_bytes = kMinSegmentBytes;
    config.segment_interval_ms = 60000;
    config.retention_ms = 3600000;
    config.min_free_bytes = 0;
    config.queue_capacity = 1024;
    config.queue_bytes = 1024 * 1024;
    config.recovery_interval_ms = 50;
    return config;
}

std::vector<std::uint8_t> make_frame(std::size_t size, std::uint8_t seed) {
    std::vector<std::uint8_t> frame(size);
    for (std::size_t index = 0; index < size; ++index) {
        frame[index] = static_cast<std::uint8_t>((seed + index) & 0xFFU);
    }
    return frame;
}

probe::FrameView view_of(std::vector<std::uint8_t>& frame) {
    probe::FrameView view;
    view.data = frame.data();
    view.size = frame.size();
    return view;
}

// 一段 pcap 文件在含 count 条 frame_size 负载时的字节数（全局头 + 记录头 + 负载）。
std::uint64_t expected_segment_bytes(std::size_t count, std::size_t frame_size) {
    return static_cast<std::uint64_t>(kPcapGlobalHeaderBytes) +
           static_cast<std::uint64_t>(count) *
               (static_cast<std::uint64_t>(kPcapRecordHeaderBytes) +
                static_cast<std::uint64_t>(frame_size));
}

bool wait_for(const std::function<bool()>& predicate, int timeout_ms = 10000) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!predicate()) {
        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

std::uint32_t read_le32(const std::uint8_t* data) {
    return static_cast<std::uint32_t>(data[0]) |
           (static_cast<std::uint32_t>(data[1]) << 8) |
           (static_cast<std::uint32_t>(data[2]) << 16) |
           (static_cast<std::uint32_t>(data[3]) << 24);
}

struct ParsedSegment {
    std::size_t records = 0;
    std::size_t payload_bytes = 0;
    std::vector<std::vector<std::uint8_t>> payloads;
};

bool parse_pcap_file(const fs::path& path, ParsedSegment& out) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return false;
    }
    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(input)),
                                    std::istreambuf_iterator<char>());
    if (bytes.size() < 24) {
        return false;
    }
    if (bytes[0] != 0xD4 || bytes[1] != 0xC3 || bytes[2] != 0xB2 || bytes[3] != 0xA1) {
        return false;
    }
    std::size_t offset = 24;
    while (offset + 16 <= bytes.size()) {
        const std::uint32_t included = read_le32(bytes.data() + offset + 8);
        const std::uint32_t original = read_le32(bytes.data() + offset + 12);
        if (included != original) {
            return false;
        }
        offset += 16;
        if (offset + included > bytes.size()) {
            return false;
        }
        out.payloads.emplace_back(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                                  bytes.begin() + static_cast<std::ptrdiff_t>(offset + included));
        out.records++;
        out.payload_bytes += included;
        offset += included;
    }
    return offset == bytes.size();
}

std::vector<fs::path> list_segments(const fs::path& directory, const char* suffix) {
    std::vector<fs::path> out;
    std::error_code ec;
    for (const fs::directory_entry& entry : fs::directory_iterator(directory, ec)) {
        const std::string name = entry.path().filename().string();
        const std::string suffix_text(suffix);
        if (name.size() >= suffix_text.size() &&
            name.compare(name.size() - suffix_text.size(), suffix_text.size(), suffix_text) ==
                0) {
            out.push_back(entry.path());
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

// 只匹配 spool-<digits>-<digits>.pcap；用于排除测试自造的非法文件。
bool is_spool_segment_name(const std::string& name) {
    const std::string prefix = "spool-";
    const std::string suffix = ".pcap";
    if (name.size() <= prefix.size() + suffix.size() + 2 ||
        name.compare(0, prefix.size(), prefix) != 0 ||
        name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
        return false;
    }
    const std::size_t body_size = name.size() - prefix.size() - suffix.size();
    const std::string body = name.substr(prefix.size(), body_size);
    const std::size_t dash = body.find('-');
    if (dash == std::string::npos || dash == 0 || dash + 1 >= body.size()) {
        return false;
    }
    for (std::size_t index = 0; index < body.size(); ++index) {
        if (index == dash) {
            continue;
        }
        if (body[index] < '0' || body[index] > '9') {
            return false;
        }
    }
    return true;
}

std::vector<fs::path> list_spool_segments(const fs::path& directory) {
    std::vector<fs::path> out;
    std::error_code ec;
    for (const fs::directory_entry& entry : fs::directory_iterator(directory, ec)) {
        const std::string name = entry.path().filename().string();
        if (is_spool_segment_name(name)) {
            out.push_back(entry.path());
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::uint64_t total_file_bytes(const fs::path& directory) {
    std::uint64_t total = 0;
    std::error_code ec;
    for (const fs::directory_entry& entry : fs::directory_iterator(directory, ec)) {
        std::error_code size_error;
        if (entry.is_regular_file(size_error) && !size_error) {
            total += static_cast<std::uint64_t>(entry.file_size(size_error));
        }
    }
    return total;
}

void write_bytes(const fs::path& path, const std::vector<std::uint8_t>& bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(reinterpret_cast<const char*>(bytes.data()),
                 static_cast<std::streamsize>(bytes.size()));
}

std::vector<std::uint8_t> pcap_header_only() {
    std::vector<std::uint8_t> header(24, 0);
    header[0] = 0xD4;
    header[1] = 0xC3;
    header[2] = 0xB2;
    header[3] = 0xA1;
    header[4] = 2;
    header[5] = 0;
    header[6] = 4;
    header[7] = 0;
    // snaplen/network 非零即可，spool 只校验 magic。
    header[16] = 0x00;
    header[17] = 0x00;
    header[18] = 0x04;
    header[19] = 0x00;
    header[20] = 1;
    return header;
}

// FEAT-03：handoff 目录与 spool 同盘；测试进程非 root，使用自身 gid 让 chown 成功。
probe::SpoolConfig handoff_config(const fs::path& spool_dir, const fs::path& ready_dir) {
    probe::SpoolConfig config = base_config(spool_dir);
    config.handoff_enabled = true;
    config.handoff_dir = ready_dir.string();
    config.handoff_gid = static_cast<std::uint32_t>(::getegid());
    return config;
}

bool read_mtime_ns(const fs::path& path, std::int64_t& out) {
    struct stat info {};
    if (::stat(path.c_str(), &info) != 0) {
        return false;
    }
    out = static_cast<std::int64_t>(info.st_mtim.tv_sec) * 1000000000LL +
          static_cast<std::int64_t>(info.st_mtim.tv_nsec);
    return true;
}

// ready 目录顶层只应有完整 .pcap 链接（quarantine 子目录不计）。
std::vector<fs::path> list_ready_top_level(const fs::path& directory) {
    std::vector<fs::path> out;
    std::error_code ec;
    for (const fs::directory_entry& entry : fs::directory_iterator(directory, ec)) {
        std::error_code type_error;
        if (entry.is_regular_file(type_error) && !type_error) {
            out.push_back(entry.path());
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

struct Fixture {
    RecordingLogger logger;
    FakeStats stats;
    std::unique_ptr<probe::ISpool> spool;
};

// 当前段已把队首记录写到 .part（但尚未轮转提交）时的等待条件。
bool wait_for_active_bytes(Fixture& fixture, std::uint64_t bytes) {
    return wait_for([&fixture, bytes]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.current_segment_bytes == bytes && gauges.queue_depth == 0;
    });
}

bool start_spool(Fixture& fixture, const probe::SpoolConfig& config) {
    std::string error;
    fixture.spool = probe::create_spool(config, fixture.logger, fixture.stats, error);
    if (!fixture.spool) {
        report_failure(__FILE__, __LINE__, "create_spool failed: " + error);
        return false;
    }
    const probe::OpResult result = fixture.spool->start();
    if (!result.ok()) {
        report_failure(__FILE__, __LINE__, "spool start failed: " + result.message);
        return false;
    }
    return true;
}

void test_write_and_size_rotation() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("write");
    probe::SpoolConfig config = base_config(directory);
    config.segment_bytes = kMinSegmentBytes;  // 24 + 2×(16+40000) 后按大小轮转
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::vector<std::uint8_t>> frames;
    for (std::uint8_t index = 0; index < 5; ++index) {
        frames.push_back(make_frame(40000, index));
        fixture.spool->submit(view_of(frames.back()));
    }
    // 前 4 帧各触发一次大小轮转；第 5 帧留在当前段，停机时完成并提交。
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.segments_completed >= 2 && gauges.queue_depth == 0;
    }));
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(4));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(5));
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(5 * 40000));
    CHECK_EQ(gauges.segments_completed, static_cast<std::uint64_t>(3));
    CHECK_EQ(gauges.queue_drops, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.write_errors, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.used_bytes, expected_segment_bytes(2, 40000) * 2 +
                                    expected_segment_bytes(1, 40000));

    const std::vector<fs::path> files = list_segments(directory, ".pcap");
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));
    CHECK_EQ(files.size(), static_cast<std::size_t>(3));
    CHECK_EQ(total_file_bytes(directory), gauges.used_bytes);
    std::size_t records = 0;
    std::uint8_t expected_seed = 0;
    for (const fs::path& file : files) {
        ParsedSegment parsed;
        CHECK_TRUE(parse_pcap_file(file, parsed));
        records += parsed.records;
        for (const std::vector<std::uint8_t>& payload : parsed.payloads) {
            CHECK_EQ(payload.size(), static_cast<std::size_t>(40000));
            for (std::size_t index = 0; index < payload.size(); ++index) {
                if (payload[index] !=
                    static_cast<std::uint8_t>((expected_seed + index) & 0xFFU)) {
                    report_failure(__FILE__, __LINE__, "payload byte mismatch");
                    remove_temp_dir(directory);
                    return;
                }
            }
            ++expected_seed;
        }
    }
    CHECK_EQ(records, static_cast<std::size_t>(5));
    remove_temp_dir(directory);
}

void test_retention_eviction() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("retention");
    probe::SpoolConfig config = base_config(directory);
    config.segment_bytes = kMinSegmentBytes;
    config.segment_interval_ms = 100;
    config.retention_ms = 1000;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(40000, 1);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.segments_completed == 1 && gauges.frames_written == 2;
    }));

    // 只推进时钟，不再提交任何帧：周期扫描必须删除越过保留窗口的完整段。
    g_wall_us.fetch_add(5000 * 1000, std::memory_order_relaxed);
    g_mono_ms.fetch_add(5000, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture]() {
        return fixture.stats.spool().segments_evicted_retention >= 1;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(2));
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(80000));
    CHECK_TRUE(gauges.segments_evicted_retention >= 1);
    CHECK_EQ(gauges.bytes_evicted_retention, expected_segment_bytes(2, 40000));
    CHECK_EQ(gauges.segments_evicted_budget, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.used_bytes, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.segment_count, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".pcap").size(), static_cast<std::size_t>(0));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));
    remove_temp_dir(directory);
}

// P1-2：空闲时也必须按段存活时间完成轮转，轮转后预算立即生效。
void test_idle_time_rotation_applies_budget() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    probe::spool_testing::set_capacity_bytes_override(100000);
    probe::spool_testing::set_free_bytes_override(80000);
    const fs::path directory = make_temp_dir("idle-budget");
    probe::SpoolConfig config = base_config(directory);
    config.max_bytes = 1024 * 1024;
    config.segment_bytes = kMinSegmentBytes;
    config.segment_interval_ms = 100;
    config.retention_ms = 3600000;
    config.min_free_bytes = 70000;  // watermark = 30000，小于一个段
    config.recovery_interval_ms = 50;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        probe::spool_testing::clear_capacity_bytes_override();
        probe::spool_testing::clear_free_bytes_override();
        remove_temp_dir(directory);
        return;
    }
    CHECK_EQ(fixture.stats.spool().max_bytes, static_cast<std::uint64_t>(30000));
    CHECK_EQ(fixture.stats.spool().watermark_bytes, static_cast<std::uint64_t>(30000));

    std::vector<std::uint8_t> frame = make_frame(40000, 2);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 40000)));
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(0));

    // 空闲推进超过 segment_interval_ms，不再提交任何帧。
    g_mono_ms.fetch_add(200, std::memory_order_relaxed);
    g_wall_us.fetch_add(200 * 1000, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.segments_completed == 1 && gauges.frames_written == 1 &&
               gauges.segments_evicted_budget >= 1 && gauges.used_bytes == 0 &&
               gauges.current_segment_bytes == 0;
    }));
    fixture.spool->stop();
    probe::spool_testing::clear_capacity_bytes_override();
    probe::spool_testing::clear_free_bytes_override();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(1));
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(40000));
    CHECK_EQ(gauges.segments_evicted_budget, static_cast<std::uint64_t>(1));
    CHECK_EQ(gauges.bytes_evicted_budget, expected_segment_bytes(1, 40000));
    CHECK_EQ(gauges.segments_evicted_retention, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.used_bytes, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.segment_count, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".pcap").size(), static_cast<std::size_t>(0));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));
    remove_temp_dir(directory);
}

// P1-2：空闲轮转后保留窗口生效（不依赖“再写一帧”触发轮转）。
void test_idle_time_rotation_applies_retention() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("idle-retention");
    probe::SpoolConfig config = base_config(directory);
    config.segment_bytes = kMinSegmentBytes;
    config.segment_interval_ms = 100;
    config.retention_ms = 1000;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(40000, 3);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 40000)));

    g_mono_ms.fetch_add(200, std::memory_order_relaxed);
    g_wall_us.fetch_add(5000 * 1000, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.segments_completed == 1 && gauges.frames_written == 1 &&
               gauges.segments_evicted_retention >= 1 && gauges.used_bytes == 0;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(40000));
    CHECK_EQ(gauges.bytes_evicted_retention, expected_segment_bytes(1, 40000));
    CHECK_EQ(gauges.used_bytes, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".pcap").size(), static_cast<std::size_t>(0));
    remove_temp_dir(directory);
}

void test_budget_eviction() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("budget");
    probe::SpoolConfig config = base_config(directory);
    config.max_bytes = 1024 * 1024;
    config.segment_bytes = kMinSegmentBytes;
    config.queue_bytes = 4 * 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    // 每帧 65536 B：加上记录头后每段必然超过 segment_bytes，逐帧轮转并触发预算淘汰。
    std::vector<std::uint8_t> frame = make_frame(65536, 4);
    for (int index = 0; index < 18; ++index) {
        fixture.spool->submit(view_of(frame));
    }
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.segments_evicted_budget >= 1 && gauges.queue_depth == 0;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(18));
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(18 * 65536));
    CHECK_TRUE(gauges.segments_evicted_budget >= 1);
    CHECK_TRUE(gauges.bytes_evicted_budget >= expected_segment_bytes(1, 65536));
    CHECK_EQ(gauges.segments_evicted_retention, static_cast<std::uint64_t>(0));
    CHECK_TRUE(gauges.used_bytes <= config.max_bytes);
    CHECK_TRUE(total_file_bytes(directory) <= config.max_bytes + config.segment_bytes);
    remove_temp_dir(directory);
}

void test_queue_overflow_does_not_block() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    probe::spool_testing::set_writer_stall(true);
    const fs::path directory = make_temp_dir("queue");
    probe::SpoolConfig config = base_config(directory);
    config.queue_capacity = 2;
    config.queue_bytes = 4096;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        probe::spool_testing::set_writer_stall(false);
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(100, 5);
    const auto started = std::chrono::steady_clock::now();
    for (int index = 0; index < 40; ++index) {
        fixture.spool->submit(view_of(frame));
    }
    const auto elapsed = std::chrono::steady_clock::now() - started;
    CHECK_TRUE(elapsed < std::chrono::seconds(2));

    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.queue_drops >= 30 && gauges.degraded_drops == 0;
    }));
    probe::spool_testing::set_writer_stall(false);
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(2, 100)));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(2));
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(200));
    CHECK_TRUE(gauges.queue_drops >= 38);
    CHECK_TRUE(gauges.queue_drop_bytes >= 3800);
    CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(0));
    remove_temp_dir(directory);
}

// 队列字节上限独立于帧数上限：超限帧与超出剩余字节的帧都只丢弃并计数。
void test_queue_bytes_limit() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    probe::spool_testing::set_writer_stall(true);
    const fs::path directory = make_temp_dir("queue-bytes");
    probe::SpoolConfig config = base_config(directory);
    config.queue_capacity = 1024;
    config.queue_bytes = 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        probe::spool_testing::set_writer_stall(false);
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> oversized = make_frame(2048, 6);
    fixture.spool->submit(view_of(oversized));  // 单帧就超过 queue_bytes
    std::vector<std::uint8_t> frame = make_frame(100, 7);
    for (int index = 0; index < 10; ++index) {
        fixture.spool->submit(view_of(frame));
    }
    fixture.spool->submit(view_of(frame));  // 1000 + 100 > 1024

    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.queue_drops == 2 && gauges.queue_drop_bytes == 2048 + 100;
    }));
    const probe::SpoolGauges queued = fixture.stats.spool();
    CHECK_EQ(queued.queue_drops, static_cast<std::uint64_t>(2));
    CHECK_EQ(queued.queue_drop_bytes, static_cast<std::uint64_t>(2048 + 100));

    probe::spool_testing::set_writer_stall(false);
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(10, 100)));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(10));
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(1000));
    CHECK_EQ(gauges.queue_drops, static_cast<std::uint64_t>(2));
    CHECK_EQ(gauges.queue_drop_bytes, static_cast<std::uint64_t>(2048 + 100));
    CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(0));
    const std::vector<fs::path> files = list_segments(directory, ".pcap");
    CHECK_EQ(files.size(), static_cast<std::size_t>(1));
    ParsedSegment parsed;
    if (files.size() == 1) {
        CHECK_TRUE(parse_pcap_file(files.front(), parsed));
        CHECK_EQ(parsed.records, static_cast<std::size_t>(10));
    }
    remove_temp_dir(directory);
}

void test_write_failure_degrades_and_recovers() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("write-error");
    probe::SpoolConfig config = base_config(directory);
    config.recovery_interval_ms = 50;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    probe::spool_testing::set_write_fault(2);  // 全部 write 失败（模拟 ENOSPC/EIO）
    std::vector<std::uint8_t> frame = make_frame(100, 8);
    for (int index = 0; index < 3; ++index) {
        fixture.spool->submit(view_of(frame));
    }
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kWriteError && gauges.write_errors > 0 &&
               gauges.degraded_drops == 3;
    }));
    CHECK_EQ(fixture.stats.spool().segments_completed, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));

    probe::spool_testing::set_write_fault(0);
    g_mono_ms.fetch_add(100, std::memory_order_relaxed);  // 越过 recovery_interval_ms
    CHECK_TRUE(wait_for([&fixture]() {
        return fixture.stats.spool().state == probe::SpoolState::kNormal;
    }));
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(2, 100)));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_TRUE(gauges.disk_recovered_events >= 1);
    CHECK_TRUE(gauges.write_errors >= 1);
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(2));
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(200));
    const std::vector<fs::path> files = list_segments(directory, ".pcap");
    CHECK_EQ(files.size(), static_cast<std::size_t>(1));
    ParsedSegment parsed;
    if (files.size() == 1) {
        CHECK_TRUE(parse_pcap_file(files.front(), parsed));
        CHECK_EQ(parsed.records, static_cast<std::size_t>(2));
    }
    remove_temp_dir(directory);
}

// P1-1：同段先成功写两帧后 fsync 失败——整个段删除，成功率不增加，
// 段内两帧计入 degraded，used_bytes 回退到 0。
void test_fsync_failure_discards_segment_counts() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("fsync-error");
    probe::SpoolConfig config = base_config(directory);
    config.segment_bytes = kMinSegmentBytes;
    config.recovery_interval_ms = 50;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(40000, 9);
    probe::spool_testing::set_write_fault(4);  // fsync 失败
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kWriteError && gauges.fsync_errors >= 1 &&
               gauges.degraded_drops == 2;
    }));
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(fixture.stats.spool().bytes_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(fixture.stats.spool().degraded_drop_bytes, static_cast<std::uint64_t>(80000));
    CHECK_EQ(fixture.stats.spool().used_bytes, static_cast<std::uint64_t>(0));
    CHECK_EQ(fixture.stats.spool().segments_completed, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".pcap").size(), static_cast<std::size_t>(0));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));

    probe::spool_testing::set_write_fault(0);
    g_mono_ms.fetch_add(100, std::memory_order_relaxed);  // 越过 recovery_interval_ms
    CHECK_TRUE(wait_for(
        [&fixture]() { return fixture.stats.spool().state == probe::SpoolState::kNormal; }));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 40000)));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(1));
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(40000));
    CHECK_EQ(gauges.used_bytes, expected_segment_bytes(1, 40000));
    const std::vector<fs::path> files = list_segments(directory, ".pcap");
    CHECK_EQ(files.size(), static_cast<std::size_t>(1));
    ParsedSegment parsed;
    if (files.size() == 1) {
        CHECK_TRUE(parse_pcap_file(files.front(), parsed));
        CHECK_EQ(parsed.records, static_cast<std::size_t>(1));
    }
    remove_temp_dir(directory);
}

// P1-1：段内已有成功写出的帧后，下一条记录写失败——已写帧随段删除，
// 成功计数保持 0，段内帧与失败批次全部计入 degraded。
void test_mid_segment_write_failure_counts_discarded_frames() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("mid-write-error");
    probe::SpoolConfig config = base_config(directory);

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(100, 10);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 100)));
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(0));

    probe::spool_testing::set_write_fault(2);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kWriteError && gauges.degraded_drops == 3;
    }));

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.degraded_drop_bytes, static_cast<std::uint64_t>(300));
    CHECK_EQ(gauges.used_bytes, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.segments_completed, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));

    probe::spool_testing::set_write_fault(0);
    g_mono_ms.fetch_add(100, std::memory_order_relaxed);
    CHECK_TRUE(wait_for(
        [&fixture]() { return fixture.stats.spool().state == probe::SpoolState::kNormal; }));
    fixture.spool->stop();
    remove_temp_dir(directory);
}

// P1-1：close 失败不得继续 rename 成完成段。
void test_close_failure_discards_segment() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("close-error");
    probe::SpoolConfig config = base_config(directory);
    config.segment_bytes = kMinSegmentBytes;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(40000, 11);
    probe::spool_testing::set_write_fault(5);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kWriteError && gauges.degraded_drops == 2 &&
               gauges.write_errors >= 1;
    }));
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(fixture.stats.spool().used_bytes, static_cast<std::uint64_t>(0));
    CHECK_EQ(fixture.stats.spool().segments_completed, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".pcap").size(), static_cast<std::size_t>(0));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));

    probe::spool_testing::set_write_fault(0);
    g_mono_ms.fetch_add(100, std::memory_order_relaxed);
    CHECK_TRUE(wait_for(
        [&fixture]() { return fixture.stats.spool().state == probe::SpoolState::kNormal; }));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 40000)));
    fixture.spool->stop();
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(1));
    remove_temp_dir(directory);
}

// P1-1：rename 失败（EACCES）同样丢弃整段并保持计数可对账。
void test_rename_failure_discards_segment() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("rename-error");
    probe::SpoolConfig config = base_config(directory);
    config.segment_bytes = kMinSegmentBytes;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(40000, 12);
    probe::spool_testing::set_write_fault(6);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kWriteError && gauges.degraded_drops == 2 &&
               gauges.write_errors >= 1;
    }));
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(fixture.stats.spool().bytes_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(fixture.stats.spool().degraded_drop_bytes, static_cast<std::uint64_t>(80000));
    CHECK_EQ(fixture.stats.spool().used_bytes, static_cast<std::uint64_t>(0));
    CHECK_EQ(fixture.stats.spool().segments_completed, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".pcap").size(), static_cast<std::size_t>(0));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));

    probe::spool_testing::set_write_fault(0);
    g_mono_ms.fetch_add(100, std::memory_order_relaxed);
    CHECK_TRUE(wait_for(
        [&fixture]() { return fixture.stats.spool().state == probe::SpoolState::kNormal; }));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 40000)));
    fixture.spool->stop();
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(1));
    remove_temp_dir(directory);
}

// set_write_fault(1)：运行期建段/打开段 EACCES，按 recovery_interval_ms 恢复。
void test_segment_open_permission_failure_recovers() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("open-eacces");
    probe::SpoolConfig config = base_config(directory);
    config.recovery_interval_ms = 50;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    probe::spool_testing::set_write_fault(1);
    std::vector<std::uint8_t> frame = make_frame(100, 13);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kWriteError && gauges.write_errors >= 1 &&
               gauges.degraded_drops == 2;
    }));
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));

    probe::spool_testing::set_write_fault(0);
    g_mono_ms.fetch_add(100, std::memory_order_relaxed);
    CHECK_TRUE(wait_for(
        [&fixture]() { return fixture.stats.spool().state == probe::SpoolState::kNormal; }));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 100)));
    fixture.spool->stop();
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(1));
    remove_temp_dir(directory);
}

// 真实只读目录（EACCES）：非 root 运行才可判定；root 会绕过权限，直接跳过。
void test_read_only_directory_runtime() {
    if (::geteuid() == 0) {
        std::printf("skip read-only directory test (running as root)\n");
        return;
    }
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("readonly");
    probe::SpoolConfig config = base_config(directory);

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::error_code permission_error;
    fs::permissions(directory, fs::perms::owner_read | fs::perms::owner_exec,
                    fs::perm_options::replace, permission_error);
    CHECK_FALSE(static_cast<bool>(permission_error));
    std::vector<std::uint8_t> frame = make_frame(100, 14);
    fixture.spool->submit(view_of(frame));
    const bool degraded = wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kWriteError && gauges.write_errors >= 1 &&
               gauges.degraded_drops == 1;
    });
    CHECK_TRUE(degraded);
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));

    fs::permissions(directory, fs::perms::owner_all, fs::perm_options::replace,
                    permission_error);
    CHECK_FALSE(static_cast<bool>(permission_error));
    probe::spool_testing::set_write_fault(0);
    g_mono_ms.fetch_add(100, std::memory_order_relaxed);
    CHECK_TRUE(wait_for(
        [&fixture]() { return fixture.stats.spool().state == probe::SpoolState::kNormal; }));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 100)));
    fixture.spool->stop();
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(1));
    remove_temp_dir(directory);
}

// .part 删除失败时不得低估 used_bytes：残留文件继续计数，周期扫描重试删除。
void test_partial_removal_failure_keeps_accounting() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("partial-residual");
    probe::SpoolConfig config = base_config(directory);

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(100, 15);
    fixture.spool->submit(view_of(frame));
    const std::uint64_t active_bytes = expected_segment_bytes(1, 100);
    CHECK_TRUE(wait_for_active_bytes(fixture, active_bytes));

    probe::spool_testing::set_remove_fail(true);
    probe::spool_testing::set_write_fault(2);
    fixture.spool->submit(view_of(frame));  // 写失败 -> 丢弃段，但 .part 删不掉
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kWriteError && gauges.degraded_drops == 2;
    }));
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(fixture.stats.spool().used_bytes, active_bytes);
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(1));

    // 恢复写入并允许删除：残留 .part 在周期扫描中被清掉，used_bytes 回到新段头。
    probe::spool_testing::set_write_fault(0);
    probe::spool_testing::set_remove_fail(false);
    g_mono_ms.fetch_add(100, std::memory_order_relaxed);
    CHECK_TRUE(wait_for(
        [&fixture]() { return fixture.stats.spool().state == probe::SpoolState::kNormal; }));
    g_mono_ms.fetch_add(5000, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture]() {
        return fixture.stats.spool().used_bytes ==
               static_cast<std::uint64_t>(kPcapGlobalHeaderBytes);
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.used_bytes, static_cast<std::uint64_t>(kPcapGlobalHeaderBytes));
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));
    remove_temp_dir(directory);
}

// 启动恢复删除 .part 失败：同样保留占用并重试，且不计为已清理。
void test_startup_partial_removal_failure_is_retried() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("startup-partial");
    probe::SpoolConfig config = base_config(directory);
    const std::int64_t now_ms = g_wall_us.load(std::memory_order_relaxed) / 1000;
    const fs::path partial =
        directory / probe::spool_testing::segment_file_name(now_ms - 500, 4, true);
    write_bytes(partial, std::vector<std::uint8_t>(64, 0x5A));
    probe::spool_testing::set_remove_fail(true);

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        probe::spool_testing::set_remove_fail(false);
        remove_temp_dir(directory);
        return;
    }
    probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.startup_partials_removed, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.used_bytes, static_cast<std::uint64_t>(64));
    CHECK_TRUE(fs::exists(partial));

    probe::spool_testing::set_remove_fail(false);
    g_mono_ms.fetch_add(5000, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture]() {
        return fixture.stats.spool().used_bytes == static_cast<std::uint64_t>(0);
    }));
    fixture.spool->stop();
    gauges = fixture.stats.spool();
    CHECK_EQ(gauges.used_bytes, static_cast<std::uint64_t>(0));
    CHECK_FALSE(fs::exists(partial));
    remove_temp_dir(directory);
}

void test_startup_recovery() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("recovery");
    probe::SpoolConfig config = base_config(directory);
    config.retention_ms = 3600000;

    const std::int64_t now_ms = g_wall_us.load(std::memory_order_relaxed) / 1000;
    const fs::path recent =
        directory / probe::spool_testing::segment_file_name(now_ms - 1000, 7, false);
    const fs::path expired =
        directory / probe::spool_testing::segment_file_name(now_ms - 7200000, 3, false);
    const fs::path partial =
        directory / probe::spool_testing::segment_file_name(now_ms - 500, 8, true);
    const fs::path notes = directory / "notes.txt";
    const fs::path invalid = directory / "spool-broken-9.pcap";

    write_bytes(recent, pcap_header_only());
    write_bytes(expired, pcap_header_only());
    write_bytes(partial, std::vector<std::uint8_t>{1, 2, 3, 4});
    write_bytes(notes, std::vector<std::uint8_t>{'k', 'e', 'e', 'p'});
    write_bytes(invalid, std::vector<std::uint8_t>{0, 0, 0, 0, 1, 2, 3, 4});
    std::vector<std::uint8_t> recent_before;
    {
        std::ifstream input(recent, std::ios::binary);
        recent_before.assign(std::istreambuf_iterator<char>(input),
                             std::istreambuf_iterator<char>());
    }

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }
    probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.state, probe::SpoolState::kNormal);
    CHECK_EQ(gauges.startup_partials_removed, static_cast<std::uint64_t>(1));
    CHECK_TRUE(gauges.startup_files_skipped >= 2);  // notes.txt + 非法 pcap 名
    CHECK_EQ(gauges.segments_evicted_retention, static_cast<std::uint64_t>(1));
    CHECK_EQ(gauges.segment_count, static_cast<std::uint64_t>(1));
    CHECK_FALSE(fs::exists(expired));
    CHECK_FALSE(fs::exists(partial));
    CHECK_TRUE(fs::exists(notes));
    CHECK_TRUE(fs::exists(invalid));
    CHECK_TRUE(fs::exists(recent));

    // 新段从已见最大 seq 之后继续，不覆盖/不改写已有段。
    std::vector<std::uint8_t> frame = make_frame(100, 16);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 100)));
    fixture.spool->stop();

    std::vector<std::uint8_t> recent_after;
    {
        std::ifstream input(recent, std::ios::binary);
        recent_after.assign(std::istreambuf_iterator<char>(input),
                            std::istreambuf_iterator<char>());
    }
    CHECK_TRUE(recent_before == recent_after);
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(1));

    const std::vector<fs::path> files = list_spool_segments(directory);
    CHECK_EQ(files.size(), static_cast<std::size_t>(2));
    std::vector<std::uint64_t> sequences;
    for (const fs::path& file : files) {
        const std::string name = file.filename().string();
        const std::string without_suffix = name.substr(0, name.size() - 5);
        const auto dash = without_suffix.rfind('-');
        CHECK_TRUE(dash != std::string::npos);
        if (dash != std::string::npos) {
            sequences.push_back(static_cast<std::uint64_t>(std::stoull(
                without_suffix.substr(dash + 1))));
        }
    }
    std::sort(sequences.begin(), sequences.end());
    CHECK_EQ(sequences.size(), static_cast<std::size_t>(2));
    CHECK_TRUE(sequences[0] != sequences[1]);
    CHECK_EQ(sequences[1], static_cast<std::uint64_t>(8));  // 已见最大 seq=7，新段从 8 开始
    remove_temp_dir(directory);
}

// FEAT-06b：业务停/恢复会在同一 Spool 实例上再次 start()。重启对账必须基于
// 目录重新登记段，不能在既有 segments_ 上重复追加（否则 segment_count/used_bytes
// 翻倍，预算与审计口径全部失真）。
void test_restart_recovery_does_not_double_count() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("restart-recovery");
    probe::SpoolConfig config = base_config(directory);
    config.segment_bytes = kMinSegmentBytes;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }
    std::vector<std::uint8_t> frame = make_frame(40000, 41);
    // 按大小轮转发生在写入之后：第 2 帧落盘后完成段 1（2 帧），第 3 帧进入
    // 活动段；stop() 完成活动段 → 磁盘上共 2 段（2 帧 + 1 帧）。
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.segments_completed == 1 && gauges.queue_depth == 0;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges first = fixture.stats.spool();
    const std::uint64_t expected_used =
        expected_segment_bytes(2, 40000) + expected_segment_bytes(1, 40000);
    CHECK_EQ(first.state, probe::SpoolState::kStopped);
    CHECK_EQ(first.segment_count, static_cast<std::uint64_t>(2));
    CHECK_EQ(first.used_bytes, expected_used);
    CHECK_EQ(first.frames_written, static_cast<std::uint64_t>(3));
    CHECK_EQ(list_spool_segments(directory).size(), static_cast<std::size_t>(2));

    // 同一实例恢复：重新扫描目录，段索引/占用不得重复累计。
    CHECK_TRUE(fixture.spool->start().ok());
    CHECK_TRUE(wait_for([&fixture, expected_used]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return current.running && current.state == probe::SpoolState::kNormal &&
               current.segment_count == 2 && current.used_bytes == expected_used;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges second = fixture.stats.spool();
    CHECK_EQ(second.segment_count, static_cast<std::uint64_t>(2));
    CHECK_EQ(second.used_bytes, expected_used);
    CHECK_EQ(second.frames_written, static_cast<std::uint64_t>(3));
    CHECK_EQ(list_spool_segments(directory).size(), static_cast<std::size_t>(2));
    CHECK_FALSE(second.handoff_enabled);  // 默认不启用 handoff 时 gauge 明确关闭
    remove_temp_dir(directory);
}

// P1-2：worker 因异常退出（running_=false，但 std::thread 仍 joinable）后，
// stop() 必须无条件 join，start() 必须防御性 join/清残留队列；C→A 恢复路径
// （stop 后 start）不得 std::terminate，残留队列按降级丢弃，重启后仍可写入。
void test_worker_abort_then_stop_start_recovers() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path parent = make_temp_dir("worker-abort");
    const fs::path spool_dir = parent / "spool";
    const fs::path ready_dir = parent / "ready";
    probe::SpoolConfig config = handoff_config(spool_dir, ready_dir);
    config.segment_bytes = kMinSegmentBytes;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }
    std::vector<std::uint8_t> frame = make_frame(40000, 51);

    // 阶段 A：暂停消费让两帧留在队列，再注入 worker 异常。
    probe::spool_testing::set_writer_stall(true);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        return fixture.stats.spool().queue_depth == 2;
    }));
    probe::spool_testing::set_worker_abort(true);
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return !gauges.running && gauges.state == probe::SpoolState::kStopped;
    }));
    CHECK_TRUE(fixture.logger.has("worker aborted"));
    // 队列仍在（未消费、未丢弃），随后由 stop() 统一 drain 计降级。
    CHECK_EQ(fixture.stats.spool().queue_depth, static_cast<std::uint64_t>(2));

    probe::spool_testing::set_writer_stall(false);
    probe::spool_testing::set_worker_abort(false);
    // stop() 对 joinable 线程无条件 join；队列残留计入降级丢弃。
    fixture.spool->stop();
    probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.state, probe::SpoolState::kStopped);
    CHECK_FALSE(gauges.running);
    CHECK_EQ(gauges.queue_depth, static_cast<std::uint64_t>(0));
    CHECK_TRUE(gauges.degraded_drops >= 2);

    // 恢复（等价 C→A 的 spool start）：新 worker 可正常工作。
    CHECK_TRUE(fixture.spool->start().ok());
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return current.running && current.state == probe::SpoolState::kNormal;
    }));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return current.queue_depth == 0 && current.current_segment_bytes > 0;
    }));

    // 阶段 B：再次异常退出，但这次不先 stop()，直接 start() 触发 start_impl
    // 的防御性 join 分支；同样不得 terminate，残留队列被 drain。
    probe::spool_testing::set_writer_stall(true);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        return fixture.stats.spool().queue_depth == 2;
    }));
    probe::spool_testing::set_worker_abort(true);
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return !current.running && current.queue_depth == 2;
    }));
    probe::spool_testing::set_writer_stall(false);
    probe::spool_testing::set_worker_abort(false);
    const std::uint64_t degraded_before_restart = fixture.stats.spool().degraded_drops;
    CHECK_TRUE(fixture.spool->start().ok());
    gauges = fixture.stats.spool();
    CHECK_EQ(gauges.queue_depth, static_cast<std::uint64_t>(0));
    CHECK_TRUE(gauges.degraded_drops >= degraded_before_restart + 2);
    // handoff 状态与恢复对账一致：重启后已链接段 = 段总数，无待补链/错误。
    CHECK_TRUE(gauges.handoff_enabled);
    CHECK_EQ(gauges.handoff_linked_segments, gauges.segment_count);
    CHECK_EQ(gauges.handoff_pending_links, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_errors, static_cast<std::uint64_t>(0));

    // 重启后继续写入，stop 完成活动段，进程存活即证明无 std::terminate。
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return current.queue_depth == 0 && current.current_segment_bytes > 0;
    }));
    fixture.spool->stop();
    gauges = fixture.stats.spool();
    CHECK_EQ(gauges.state, probe::SpoolState::kStopped);
    CHECK_TRUE(gauges.frames_written >= 2);
    CHECK_EQ(gauges.handoff_linked_segments, gauges.segment_count);
    CHECK_EQ(gauges.handoff_pending_links, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_errors, static_cast<std::uint64_t>(0));
    remove_temp_dir(parent);
}

void test_unavailable_directory() {
    reset_test_environment();
    const fs::path directory = make_temp_dir("unavailable");
    const fs::path not_a_directory = directory / "file";
    write_bytes(not_a_directory, std::vector<std::uint8_t>{1});
    probe::SpoolConfig config = base_config(not_a_directory);  // 路径是普通文件

    NullLogger logger;
    FakeStats stats;
    std::string error;
    std::unique_ptr<probe::ISpool> spool = probe::create_spool(config, logger, stats, error);
    CHECK_TRUE(spool != nullptr);
    if (spool) {
        const probe::OpResult result = spool->start();
        CHECK_FALSE(result.ok());
        CHECK_EQ(spool->state(), probe::SpoolState::kUnavailable);
        // 降级后 submit 不得抛异常/阻塞，只计数；停机时发布一次最终计数。
        std::vector<std::uint8_t> frame = make_frame(64, 17);
        spool->submit(view_of(frame));
        spool->stop();
        const probe::SpoolGauges gauges = stats.spool();
        CHECK_EQ(gauges.state, probe::SpoolState::kUnavailable);
        CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(1));
    }
    remove_temp_dir(directory);
}

void test_disk_low_pauses_without_backpressure() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    probe::spool_testing::set_free_bytes_override(500);  // 低于 min_free_bytes
    const fs::path directory = make_temp_dir("disk-low");
    probe::SpoolConfig config = base_config(directory);
    config.min_free_bytes = 1000;
    config.recovery_interval_ms = 50;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        probe::spool_testing::clear_free_bytes_override();
        remove_temp_dir(directory);
        return;
    }

    // 第一次维护扫描发现可用空间低于 OS 预留：暂停写入，但不影响 capture。
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kDiskLow && gauges.disk_low_events >= 1;
    }));
    std::vector<std::uint8_t> frame = make_frame(100, 18);
    const auto started = std::chrono::steady_clock::now();
    for (int index = 0; index < 3; ++index) {
        fixture.spool->submit(view_of(frame));
    }
    CHECK_TRUE(std::chrono::steady_clock::now() - started < std::chrono::seconds(2));

    // 空间恢复后按 recovery_interval_ms 自动恢复；降级期间的帧计入 degraded_drops。
    probe::spool_testing::set_free_bytes_override(4096);
    g_mono_ms.fetch_add(200, std::memory_order_relaxed);
    CHECK_TRUE(wait_for(
        [&fixture]() { return fixture.stats.spool().state == probe::SpoolState::kNormal; }));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 100)));
    fixture.spool->stop();
    probe::spool_testing::clear_free_bytes_override();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_TRUE(gauges.disk_low_events >= 1);
    CHECK_TRUE(gauges.disk_recovered_events >= 1);
    CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(3));
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(1));
    CHECK_EQ(gauges.write_errors, static_cast<std::uint64_t>(0));
    remove_temp_dir(directory);
}

void test_short_write_retries() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("short-write");
    probe::SpoolConfig config = base_config(directory);

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    // 第一次 write 短写一半，按 POSIX 语义重试补齐；不应降级，只计 short_writes。
    probe::spool_testing::set_write_fault(3);
    std::vector<std::uint8_t> frame = make_frame(100, 19);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.current_segment_bytes == expected_segment_bytes(1, 100) &&
               gauges.short_writes >= 1 && gauges.write_errors == 0 &&
               gauges.state == probe::SpoolState::kNormal;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_TRUE(gauges.short_writes >= 1);
    CHECK_EQ(gauges.write_errors, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(1));
    const std::vector<fs::path> files = list_segments(directory, ".pcap");
    CHECK_EQ(files.size(), static_cast<std::size_t>(1));
    ParsedSegment parsed;
    if (files.size() == 1) {
        CHECK_TRUE(parse_pcap_file(files.front(), parsed));
        CHECK_EQ(parsed.records, static_cast<std::size_t>(1));
        CHECK_EQ(parsed.payload_bytes, static_cast<std::size_t>(100));
    }
    remove_temp_dir(directory);
}

void test_creates_missing_directory() {
    reset_test_environment();
    const fs::path parent = make_temp_dir("create");
    const fs::path directory = parent / "nested" / "spool";
    probe::SpoolConfig config = base_config(directory);
    CHECK_FALSE(fs::exists(directory));

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }
    CHECK_TRUE(fs::is_directory(directory));
    // 新建目录只允许属主访问（0700）。
    const fs::perms permissions = fs::status(directory).permissions();
    CHECK_TRUE((permissions & fs::perms::owner_all) == fs::perms::owner_all);
    CHECK_TRUE((permissions & (fs::perms::group_all | fs::perms::others_all)) ==
               fs::perms::none);

    std::vector<std::uint8_t> frame = make_frame(80, 20);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 80)));
    fixture.spool->stop();
    CHECK_EQ(fixture.stats.spool().frames_written, static_cast<std::uint64_t>(1));
    CHECK_EQ(list_segments(directory, ".pcap").size(), static_cast<std::size_t>(1));
    remove_temp_dir(parent);
}

void test_capacity_watermark_clamp() {
    reset_test_environment();
    probe::spool_testing::set_capacity_bytes_override(10000);
    probe::spool_testing::set_free_bytes_override(5000);
    const fs::path directory = make_temp_dir("watermark");
    probe::SpoolConfig config = base_config(directory);
    config.min_free_bytes = 2000;
    config.max_bytes = 1024 * 1024;
    config.segment_bytes = kMinSegmentBytes;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        probe::spool_testing::clear_capacity_bytes_override();
        probe::spool_testing::clear_free_bytes_override();
        remove_temp_dir(directory);
        return;
    }
    // combined watermark = 10000 - 2000；spool 生效上限被收紧到 8000。
    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.max_bytes, static_cast<std::uint64_t>(8000));
    CHECK_EQ(gauges.watermark_bytes, static_cast<std::uint64_t>(8000));
    CHECK_EQ(gauges.budget_warnings, static_cast<std::uint64_t>(1));
    CHECK_EQ(gauges.state, probe::SpoolState::kNormal);
    fixture.spool->stop();
    probe::spool_testing::clear_capacity_bytes_override();
    probe::spool_testing::clear_free_bytes_override();
    remove_temp_dir(directory);
}

// C <= R（容量不大于 OS 预留）：启动恢复必须按预算 0 清理已有完整段，然后 disk_low。
void test_capacity_not_above_reserve_clears_existing_segments() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    probe::spool_testing::set_capacity_bytes_override(1000);
    probe::spool_testing::set_free_bytes_override(5000);
    const fs::path directory = make_temp_dir("zero-budget");
    const std::int64_t now_ms = g_wall_us.load(std::memory_order_relaxed) / 1000;
    const fs::path existing =
        directory / probe::spool_testing::segment_file_name(now_ms - 1000, 5, false);
    write_bytes(existing, pcap_header_only());
    probe::SpoolConfig config = base_config(directory);
    config.min_free_bytes = 2000;
    config.max_bytes = 1024 * 1024;
    config.segment_bytes = kMinSegmentBytes;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        probe::spool_testing::clear_capacity_bytes_override();
        probe::spool_testing::clear_free_bytes_override();
        remove_temp_dir(directory);
        return;
    }
    const probe::SpoolGauges started = fixture.stats.spool();
    CHECK_EQ(started.max_bytes, static_cast<std::uint64_t>(0));
    CHECK_EQ(started.watermark_bytes, static_cast<std::uint64_t>(0));
    CHECK_EQ(started.state, probe::SpoolState::kDiskLow);
    CHECK_TRUE(started.disk_low_events >= 1);
    CHECK_EQ(started.segments_evicted_budget, static_cast<std::uint64_t>(1));
    CHECK_EQ(started.bytes_evicted_budget,
             static_cast<std::uint64_t>(kPcapGlobalHeaderBytes));
    CHECK_EQ(started.used_bytes, static_cast<std::uint64_t>(0));
    CHECK_FALSE(fs::exists(existing));

    // 预算 0 时不写盘，新帧只计入 degraded。
    std::vector<std::uint8_t> frame = make_frame(64, 21);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kDiskLow && gauges.degraded_drops == 1;
    }));
    fixture.spool->stop();
    probe::spool_testing::clear_capacity_bytes_override();
    probe::spool_testing::clear_free_bytes_override();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(1));
    CHECK_EQ(list_segments(directory, ".pcap").size(), static_cast<std::size_t>(0));
    remove_temp_dir(directory);
}

void test_disabled_spool() {
    reset_test_environment();
    const fs::path directory = make_temp_dir("disabled");
    probe::SpoolConfig config = base_config(directory);
    config.enabled = false;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }
    std::vector<std::uint8_t> frame = make_frame(64, 22);
    fixture.spool->submit(view_of(frame));
    fixture.spool->stop();
    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_FALSE(gauges.enabled);
    CHECK_EQ(gauges.state, probe::SpoolState::kDisabled);
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.queue_drops, static_cast<std::uint64_t>(0));
    remove_temp_dir(directory);
}

// ---------------------------------------------------------------------------
// FEAT-03 handoff（spool → Suricata sidecar）
// ---------------------------------------------------------------------------

// 完成段在 ready 中可见（硬链接、0640/group、mtime 稳定）；.part 永不可见。
void test_handoff_exposes_completed_segments() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path parent = make_temp_dir("handoff");
    const fs::path spool_dir = parent / "spool";
    const fs::path ready_dir = parent / "ready";
    probe::SpoolConfig config = handoff_config(spool_dir, ready_dir);
    config.segment_bytes = kMinSegmentBytes;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }

    // 新建 ready 目录：group rwx + setgid + handoff_gid；quarantine 已预建。
    CHECK_TRUE(fs::is_directory(ready_dir));
    CHECK_TRUE(fs::is_directory(ready_dir / "quarantine"));
    const fs::perms ready_permissions = fs::status(ready_dir).permissions();
    CHECK_TRUE((ready_permissions & fs::perms::group_all) == fs::perms::group_all);
    CHECK_TRUE((ready_permissions & fs::perms::set_gid) != fs::perms::none);
    struct stat ready_stat {};
    CHECK_EQ(::stat(ready_dir.c_str(), &ready_stat), 0);
    CHECK_EQ(static_cast<std::uint32_t>(ready_stat.st_gid),
             static_cast<std::uint32_t>(::getegid()));

    // 活动段（.part）绝不可见：只写 1 帧，未达轮转阈值。
    std::vector<std::uint8_t> frame = make_frame(40000, 30);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for_active_bytes(fixture, expected_segment_bytes(1, 40000)));
    CHECK_EQ(list_ready_top_level(ready_dir).size(), static_cast<std::size_t>(0));

    // 第 2 帧触发大小轮转 → ready 出现完整段硬链接。
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&ready_dir]() {
        return list_spool_segments(ready_dir).size() == 1;
    }));
    const std::vector<fs::path> spool_files = list_spool_segments(spool_dir);
    CHECK_EQ(spool_files.size(), static_cast<std::size_t>(1));
    std::int64_t first_mtime = 0;
    if (spool_files.size() == 1) {
        const fs::path link = ready_dir / spool_files.front().filename();
        CHECK_TRUE(fs::exists(link));
        std::error_code equivalent_error;
        CHECK_TRUE(fs::equivalent(link, spool_files.front(), equivalent_error));
        CHECK_FALSE(equivalent_error);
        struct stat info {};
        CHECK_EQ(::stat(link.c_str(), &info), 0);
        CHECK_EQ(info.st_mode & 07777, 0640);
        CHECK_EQ(static_cast<std::uint32_t>(info.st_gid), config.handoff_gid);
        CHECK_TRUE(read_mtime_ns(link, first_mtime));
        CHECK_TRUE(first_mtime > 0);

        // 关闭后 mtime 稳定：后续段完成不得改动已链接段的 mtime。
        fixture.spool->submit(view_of(frame));
        fixture.spool->submit(view_of(frame));
        CHECK_TRUE(wait_for([&ready_dir]() {
            return list_spool_segments(ready_dir).size() == 2;
        }));
        std::int64_t again = 0;
        CHECK_TRUE(read_mtime_ns(link, again));
        CHECK_EQ(again, first_mtime);
    }

    fixture.spool->stop();
    for (const fs::path& path : list_ready_top_level(ready_dir)) {
        CHECK_TRUE(path.extension() == ".pcap");
        CHECK_TRUE(path.filename().string().find(".part") == std::string::npos);
    }
    CHECK_EQ(list_segments(spool_dir, ".part").size(), static_cast<std::size_t>(0));
    CHECK_EQ(list_spool_segments(ready_dir).size(), list_spool_segments(spool_dir).size());
    remove_temp_dir(parent);
}

// 同一 wall clock 下完成的多个段必须获得严格递增的 mtime（Suricata 目录模式
// 用 `mtime <= last_processed` 跳过旧文件，纳秒级唯一性由生产者保证）。
void test_handoff_same_wall_clock_segments_get_monotonic_mtime() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path parent = make_temp_dir("handoff-mtime");
    const fs::path spool_dir = parent / "spool";
    const fs::path ready_dir = parent / "ready";
    probe::SpoolConfig config = handoff_config(spool_dir, ready_dir);
    config.segment_bytes = kMinSegmentBytes;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }
    std::vector<std::uint8_t> frame = make_frame(40000, 31);
    for (int index = 0; index < 4; ++index) {
        fixture.spool->submit(view_of(frame));
    }
    CHECK_TRUE(wait_for([&ready_dir]() {
        return list_spool_segments(ready_dir).size() == 2;
    }));
    fixture.spool->stop();

    const std::vector<fs::path> links = list_spool_segments(ready_dir);
    CHECK_EQ(links.size(), static_cast<std::size_t>(2));
    if (links.size() == 2) {
        std::int64_t first = 0;
        std::int64_t second = 0;
        CHECK_TRUE(read_mtime_ns(links[0], first));
        CHECK_TRUE(read_mtime_ns(links[1], second));
        CHECK_TRUE(second > first);
    }
    remove_temp_dir(parent);
}

// 保留窗口淘汰必须同时删除 ready 链接（否则硬链接继续占盘、预算失真）。
void test_handoff_retention_removes_link_and_segment() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path parent = make_temp_dir("handoff-retention");
    const fs::path spool_dir = parent / "spool";
    const fs::path ready_dir = parent / "ready";
    probe::SpoolConfig config = handoff_config(spool_dir, ready_dir);
    config.segment_bytes = kMinSegmentBytes;
    config.segment_interval_ms = 100;
    config.retention_ms = 1000;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }
    std::vector<std::uint8_t> frame = make_frame(40000, 32);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture, &ready_dir]() {
        return fixture.stats.spool().segments_completed == 1 &&
               list_spool_segments(ready_dir).size() == 1;
    }));

    g_wall_us.fetch_add(5000 * 1000, std::memory_order_relaxed);
    g_mono_ms.fetch_add(5000, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture, &ready_dir, &spool_dir]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.segments_evicted_retention >= 1 && gauges.used_bytes == 0 &&
               list_spool_segments(ready_dir).empty() &&
               list_spool_segments(spool_dir).empty();
    }));
    fixture.spool->stop();
    CHECK_EQ(list_ready_top_level(ready_dir).size(), static_cast<std::size_t>(0));
    // FEAT-06b：淘汰后 handoff gauge 同步归零（linked/pending 只统计当前完整段）。
    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_TRUE(gauges.handoff_enabled);
    CHECK_EQ(gauges.handoff_linked_segments, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_pending_links, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_errors, static_cast<std::uint64_t>(0));
    remove_temp_dir(parent);
}

// P2-3：淘汰顺序必须是“先 spool 段、后 ready 链接”。段删除失败时不得删除链接
// 或提前释放 used_bytes_/登记淘汰；否则 linked_segments 与磁盘真实状态不一致。
// 恢复删除能力后，同一段正常淘汰两侧，gauge 归零。
void test_eviction_segment_remove_failure_keeps_link_and_accounting() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path parent = make_temp_dir("evict-remove-fail");
    const fs::path spool_dir = parent / "spool";
    const fs::path ready_dir = parent / "ready";
    probe::SpoolConfig config = handoff_config(spool_dir, ready_dir);
    config.segment_bytes = kMinSegmentBytes;
    config.segment_interval_ms = 100;
    config.retention_ms = 1000;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }
    std::vector<std::uint8_t> frame = make_frame(40000, 61);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture, &ready_dir]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.segments_completed == 1 &&
               gauges.handoff_linked_segments == 1 &&
               list_spool_segments(ready_dir).size() == 1;
    }));
    const std::uint64_t expected = expected_segment_bytes(2, 40000);
    CHECK_EQ(fixture.stats.spool().used_bytes, expected);
    const std::vector<fs::path> spool_segments = list_spool_segments(spool_dir);
    CHECK_EQ(spool_segments.size(), static_cast<std::size_t>(1));

    probe::spool_testing::set_remove_fail(true);
    g_wall_us.fetch_add(5000 * 1000, std::memory_order_relaxed);
    g_mono_ms.fetch_add(5000, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture]() {
        return fixture.stats.spool().write_errors >= 1;  // 淘汰删除失败已记录
    }));
    probe::SpoolGauges gauges = fixture.stats.spool();
    // 段和链接都还在：不得提前登记淘汰/释放字节/把链接算丢。
    CHECK_EQ(gauges.segments_evicted_retention, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.used_bytes, expected);
    CHECK_EQ(gauges.segment_count, static_cast<std::uint64_t>(1));
    CHECK_EQ(gauges.handoff_linked_segments, static_cast<std::uint64_t>(1));
    CHECK_EQ(gauges.handoff_pending_links, static_cast<std::uint64_t>(0));
    CHECK_TRUE(fs::exists(spool_segments.front()));
    CHECK_EQ(list_spool_segments(ready_dir).size(), static_cast<std::size_t>(1));

    // 恢复删除能力：下一轮 sweep 正常淘汰段 + 链接。
    probe::spool_testing::set_remove_fail(false);
    g_wall_us.fetch_add(5000 * 1000, std::memory_order_relaxed);
    g_mono_ms.fetch_add(5000, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture, &ready_dir, &spool_dir]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return current.segments_evicted_retention >= 1 && current.used_bytes == 0 &&
               current.segment_count == 0 &&
               list_spool_segments(ready_dir).empty() &&
               list_spool_segments(spool_dir).empty();
    }));
    gauges = fixture.stats.spool();
    CHECK_EQ(gauges.handoff_linked_segments, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_pending_links, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_errors, static_cast<std::uint64_t>(0));
    fixture.spool->stop();
    remove_temp_dir(parent);
}

// P2-3 续：段删除成功但 ready 链接删除失败（目录只读）时，链接作为 orphan 继续
// 计入 used_bytes_ 并周期重试；期间 linked/pending 只反映 segments_，不得虚报。
// 权限恢复后 orphan 链接被清理，占用归零。root 不受权限限制，跳过。
void test_eviction_orphan_handoff_link_retry_keeps_accounting() {
    if (::geteuid() == 0) {
        return;
    }
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path parent = make_temp_dir("evict-orphan-link");
    const fs::path spool_dir = parent / "spool";
    const fs::path ready_dir = parent / "ready";
    probe::SpoolConfig config = handoff_config(spool_dir, ready_dir);
    config.segment_bytes = kMinSegmentBytes;
    config.segment_interval_ms = 100;
    config.retention_ms = 1000;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }
    std::vector<std::uint8_t> frame = make_frame(40000, 62);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture, &ready_dir]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.segments_completed == 1 &&
               gauges.handoff_linked_segments == 1 &&
               list_spool_segments(ready_dir).size() == 1;
    }));
    const std::uint64_t expected = expected_segment_bytes(2, 40000);

    // ready 只读：spool 段可删、链接删不掉。
    CHECK_EQ(::chmod(ready_dir.c_str(), 0555), 0);
    g_wall_us.fetch_add(5000 * 1000, std::memory_order_relaxed);
    g_mono_ms.fetch_add(5000, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return current.segments_evicted_retention >= 1 && current.handoff_errors >= 1;
    }));
    probe::SpoolGauges gauges = fixture.stats.spool();
    // 段已淘汰，但链接仍在磁盘上且字节继续计入：不得提前释放。
    CHECK_EQ(gauges.segment_count, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.used_bytes, expected);
    CHECK_EQ(gauges.handoff_linked_segments, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_pending_links, static_cast<std::uint64_t>(0));
    CHECK_TRUE(list_spool_segments(spool_dir).empty());
    CHECK_EQ(list_spool_segments(ready_dir).size(), static_cast<std::size_t>(1));
    CHECK_TRUE(fixture.logger.has("cannot remove handoff link"));
    CHECK_TRUE(fixture.logger.has("will retry"));
    const std::uint64_t errors_seen = gauges.handoff_errors;

    CHECK_EQ(::chmod(ready_dir.c_str(), 02770), 0);
    g_wall_us.fetch_add(5000 * 1000, std::memory_order_relaxed);
    g_mono_ms.fetch_add(5000, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture, &ready_dir]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return current.used_bytes == 0 && list_spool_segments(ready_dir).empty();
    }));
    gauges = fixture.stats.spool();
    CHECK_EQ(gauges.used_bytes, static_cast<std::uint64_t>(0));
    CHECK_TRUE(gauges.handoff_errors >= errors_seen);  // 累计错误保留，不因重试清零
    fixture.spool->stop();
    remove_temp_dir(parent);
}

// FEAT-06b：handoff gauge 随链接结果更新（linked/pending/errors/last_error），
// 不改变 FEAT-03 的链接/quarantine/重试语义。
void test_handoff_gauges_track_links_and_failures() {
    if (::geteuid() == 0) {
        return;  // root 不受 0555 限制，无法制造链接失败
    }
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path parent = make_temp_dir("handoff-gauge");
    const fs::path spool_dir = parent / "spool";
    const fs::path ready_dir = parent / "ready";
    probe::SpoolConfig config = handoff_config(spool_dir, ready_dir);
    config.segment_bytes = kMinSegmentBytes;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }
    // 初始：已启用、目录可见、无段/无错误。
    probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_TRUE(gauges.handoff_enabled);
    CHECK_EQ(gauges.handoff_dir, ready_dir.string());
    CHECK_EQ(gauges.handoff_linked_segments, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_pending_links, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_errors, static_cast<std::uint64_t>(0));
    CHECK_TRUE(gauges.handoff_last_error.empty());

    // ready 目录只读：完整段链接失败 → pending=1、errors 增长、last_error 非空。
    CHECK_EQ(::chmod(ready_dir.c_str(), 0555), 0);
    std::vector<std::uint8_t> frame = make_frame(40000, 44);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return current.segments_completed == 1 && current.handoff_errors >= 1 &&
               current.handoff_pending_links == 1;
    }));
    gauges = fixture.stats.spool();
    CHECK_EQ(gauges.handoff_linked_segments, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_pending_links, static_cast<std::uint64_t>(1));
    CHECK_TRUE(gauges.handoff_errors >= 1);
    CHECK_TRUE(gauges.handoff_last_error.find("handoff") != std::string::npos);

    // 恢复权限 + 推进时钟：周期重试补链，pending 归零、linked=1；errors 保留累计值。
    CHECK_EQ(::chmod(ready_dir.c_str(), 02770), 0);
    g_mono_ms.fetch_add(1100, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return current.handoff_pending_links == 0 && current.handoff_linked_segments == 1;
    }));
    const std::uint64_t errors_after_retry = fixture.stats.spool().handoff_errors;
    CHECK_TRUE(errors_after_retry >= 1);

    // 再完成一段：linked 递增，pending 归零。
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges current = fixture.stats.spool();
        return current.segments_completed == 2 && current.handoff_linked_segments == 2;
    }));
    gauges = fixture.stats.spool();
    CHECK_EQ(gauges.handoff_linked_segments, static_cast<std::uint64_t>(2));
    CHECK_EQ(gauges.handoff_pending_links, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.handoff_errors, errors_after_retry);

    fixture.spool->stop();
    remove_temp_dir(parent);
}

// 启动对账：
//  - spool 段存在且 ready 缺失 → 补链；
//  - quarantine 中（含 .N 后缀）→ 永不补链；
//  - ready 有链接但 spool 已无该段 → 删除残留链接；
//  - 不认识的 ready 文件 → 保留。
void test_handoff_startup_reconciliation() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path parent = make_temp_dir("handoff-reconcile");
    const fs::path spool_dir = parent / "spool";
    const fs::path ready_dir = parent / "ready";
    const fs::path quarantine_dir = ready_dir / "quarantine";
    fs::create_directories(spool_dir);
    fs::create_directories(quarantine_dir);

    const std::int64_t now_ms = g_wall_us.load(std::memory_order_relaxed) / 1000;
    const std::string keep_name =
        probe::spool_testing::segment_file_name(now_ms - 1000, 1, false);
    const std::string quarantined_name =
        probe::spool_testing::segment_file_name(now_ms - 1000, 2, false);
    const std::string suffixed_name =
        probe::spool_testing::segment_file_name(now_ms - 1000, 3, false);
    const std::string stale_name =
        probe::spool_testing::segment_file_name(now_ms - 1000, 4, false);

    write_bytes(spool_dir / keep_name, pcap_header_only());
    write_bytes(spool_dir / quarantined_name, pcap_header_only());
    write_bytes(spool_dir / suffixed_name, pcap_header_only());
    // quarantine 保留段名（第二次失败为 `<name>.1`）。
    write_bytes(quarantine_dir / quarantined_name, std::vector<std::uint8_t>{0, 1, 2});
    write_bytes(quarantine_dir / (suffixed_name + ".1"), std::vector<std::uint8_t>{3, 4, 5});
    // 仅存在于 ready 的历史残留与未知文件。
    write_bytes(ready_dir / stale_name, pcap_header_only());
    write_bytes(ready_dir / "notes.txt", std::vector<std::uint8_t>{'k', 'e', 'e', 'p'});

    probe::SpoolConfig config = handoff_config(spool_dir, ready_dir);
    config.retention_ms = 3600000;
    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }

    CHECK_TRUE(fs::exists(ready_dir / keep_name));
    CHECK_TRUE(fs::equivalent(ready_dir / keep_name, spool_dir / keep_name));
    CHECK_FALSE(fs::exists(ready_dir / quarantined_name));
    CHECK_FALSE(fs::exists(ready_dir / suffixed_name));
    CHECK_FALSE(fs::exists(ready_dir / stale_name));
    CHECK_TRUE(fs::exists(ready_dir / "notes.txt"));
    CHECK_TRUE(fs::exists(quarantine_dir / quarantined_name));
    CHECK_TRUE(fs::exists(quarantine_dir / (suffixed_name + ".1")));
    CHECK_EQ(fixture.stats.spool().segment_count, static_cast<std::uint64_t>(3));
    CHECK_TRUE(fixture.logger.has("handoff reconcile"));
    CHECK_TRUE(fixture.logger.has("stale_removed=1"));
    CHECK_TRUE(fixture.logger.has("quarantined=2"));
    fixture.spool->stop();
    remove_temp_dir(parent);
}

// 链接失败不回滚段；权限恢复后周期扫描补链。root 不受目录写权限限制，跳过。
void test_handoff_link_failure_retries() {
    if (::geteuid() == 0) {
        return;
    }
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path parent = make_temp_dir("handoff-retry");
    const fs::path spool_dir = parent / "spool";
    const fs::path ready_dir = parent / "ready";
    probe::SpoolConfig config = handoff_config(spool_dir, ready_dir);
    config.segment_bytes = kMinSegmentBytes;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }
    CHECK_EQ(::chmod(ready_dir.c_str(), 0555), 0);

    std::vector<std::uint8_t> frame = make_frame(40000, 33);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.segments_completed == 1 && gauges.frames_written == 2 &&
               gauges.used_bytes == expected_segment_bytes(2, 40000);
    }));
    CHECK_EQ(list_spool_segments(ready_dir).size(), static_cast<std::size_t>(0));
    CHECK_TRUE(fixture.logger.has("handoff link"));

    CHECK_EQ(::chmod(ready_dir.c_str(), 02770), 0);
    g_mono_ms.fetch_add(1100, std::memory_order_relaxed);
    CHECK_TRUE(wait_for([&ready_dir]() {
        return list_spool_segments(ready_dir).size() == 1;
    }));
    // 补链成功的段保持 complete/成功计数，不产生丢弃。
    CHECK_EQ(fixture.stats.spool().degraded_drops, static_cast<std::uint64_t>(0));
    fixture.spool->stop();
    remove_temp_dir(parent);
}

// 默认关闭 handoff 时不得创建 ready 目录（FEAT-02 行为不变）。
void test_handoff_disabled_keeps_ready_dir_absent() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path parent = make_temp_dir("handoff-disabled");
    const fs::path spool_dir = parent / "spool";
    const fs::path ready_dir = parent / "ready";
    probe::SpoolConfig config = base_config(spool_dir);
    config.segment_bytes = kMinSegmentBytes;
    config.handoff_dir = ready_dir.string();

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(parent);
        return;
    }
    std::vector<std::uint8_t> frame = make_frame(40000, 34);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        return fixture.stats.spool().segments_completed == 1;
    }));
    fixture.spool->stop();
    CHECK_FALSE(fs::exists(ready_dir));
    remove_temp_dir(parent);
}

// handoff 目录不可用必须让 spool 进入 unavailable（可诊断），而不是静默继续。
void test_handoff_directory_failures() {
    reset_test_environment();
    const fs::path parent = make_temp_dir("handoff-fail");
    const fs::path spool_dir = parent / "spool";
    const fs::path not_a_directory = parent / "ready-file";
    write_bytes(not_a_directory, std::vector<std::uint8_t>{1});

    probe::SpoolConfig config = handoff_config(spool_dir, not_a_directory);
    NullLogger logger;
    FakeStats stats;
    std::string error;
    std::unique_ptr<probe::ISpool> spool = probe::create_spool(config, logger, stats, error);
    CHECK_TRUE(spool != nullptr);
    if (spool) {
        const probe::OpResult result = spool->start();
        CHECK_FALSE(result.ok());
        CHECK_EQ(spool->state(), probe::SpoolState::kUnavailable);
        spool->stop();
    }

    // 同一目录 / 空目录 / 控制字符由配置校验拒绝（与 --check-config 一致）。
    probe::SpoolConfig same = base_config(spool_dir);
    same.handoff_enabled = true;
    same.handoff_dir = spool_dir.string();
    CHECK_TRUE(probe::create_spool(same, logger, stats, error) == nullptr);
    probe::SpoolConfig empty = base_config(spool_dir);
    empty.handoff_enabled = true;
    empty.handoff_dir.clear();
    CHECK_TRUE(probe::create_spool(empty, logger, stats, error) == nullptr);
    probe::SpoolConfig control = base_config(spool_dir);
    control.handoff_enabled = true;
    control.handoff_dir = "/tmp/probe-\x01-ready";
    CHECK_TRUE(probe::create_spool(control, logger, stats, error) == nullptr);

    // 跨文件系统（硬链接不可用）在启动时明确失败；/dev/shm 不可用时跳过。
    const fs::path other_parent =
        fs::path("/dev/shm") / unique_temp_name("handoff-cross-device");
    std::error_code ec;
    fs::create_directories(other_parent, ec);
    if (!ec && fs::is_directory(other_parent)) {
        struct stat spool_stat {};
        struct stat other_stat {};
        if (::stat(parent.c_str(), &spool_stat) == 0 &&
            ::stat(other_parent.c_str(), &other_stat) == 0 &&
            spool_stat.st_dev != other_stat.st_dev) {
            const fs::path cross_spool = parent / "cross-spool";
            probe::SpoolConfig cross = handoff_config(cross_spool, other_parent / "ready");
            std::unique_ptr<probe::ISpool> cross_spool_handle =
                probe::create_spool(cross, logger, stats, error);
            CHECK_TRUE(cross_spool_handle != nullptr);
            if (cross_spool_handle) {
                const probe::OpResult result = cross_spool_handle->start();
                CHECK_FALSE(result.ok());
                CHECK_EQ(cross_spool_handle->state(), probe::SpoolState::kUnavailable);
                cross_spool_handle->stop();
            }
        }
        remove_temp_dir(other_parent);
    }
    remove_temp_dir(parent);
}

// 直接调用 create_spool 的范围校验必须与框架配置层一致（--check-config）。
void test_invalid_config_rejected() {
    auto rejected = [](const probe::SpoolConfig& config) {
        NullLogger logger;
        FakeStats stats;
        std::string error;
        std::unique_ptr<probe::ISpool> spool = probe::create_spool(config, logger, stats, error);
        return spool == nullptr && !error.empty();
    };
    auto base = []() {
        probe::SpoolConfig config;
        config.path = "/tmp/probe-spool-validate";
        return config;
    };

    probe::SpoolConfig config = base();

    config.max_bytes = 1048575;
    CHECK_TRUE(rejected(config));
    config = base();
    config.max_bytes = 1099511627777ULL;
    CHECK_TRUE(rejected(config));
    config = base();
    config.segment_bytes = 65535;
    CHECK_TRUE(rejected(config));
    config = base();
    config.segment_bytes = config.max_bytes + 1;
    CHECK_TRUE(rejected(config));
    config = base();
    config.segment_interval_ms = 99;
    CHECK_TRUE(rejected(config));
    config = base();
    config.segment_interval_ms = 3600001;
    CHECK_TRUE(rejected(config));
    config = base();
    config.retention_ms = 999;
    CHECK_TRUE(rejected(config));
    config = base();
    config.retention_ms = 86400001;
    CHECK_TRUE(rejected(config));
    config = base();
    config.min_free_bytes = 1099511627777ULL;
    CHECK_TRUE(rejected(config));
    config = base();
    config.queue_capacity = 0;
    CHECK_TRUE(rejected(config));
    config = base();
    config.queue_capacity = 1000001;
    CHECK_TRUE(rejected(config));
    config = base();
    config.queue_bytes = 1023;
    CHECK_TRUE(rejected(config));
    config = base();
    config.queue_bytes = 1073741825;
    CHECK_TRUE(rejected(config));
    config = base();
    config.recovery_interval_ms = 49;
    CHECK_TRUE(rejected(config));
    config = base();
    config.recovery_interval_ms = 60001;
    CHECK_TRUE(rejected(config));
    config = base();
    config.path.clear();
    CHECK_TRUE(rejected(config));
    config = base();
    config.path = "/tmp/probe-\x01-spool";
    CHECK_TRUE(rejected(config));
    config = base();
    config.enabled = false;
    config.max_bytes = 0;
    CHECK_TRUE(rejected(config));  // 与框架一致：范围校验不因 enabled=false 跳过
    config = base();
    config.handoff_enabled = true;
    config.handoff_dir.clear();
    CHECK_TRUE(rejected(config));
    config = base();
    config.handoff_enabled = true;
    config.handoff_dir = config.path;
    CHECK_TRUE(rejected(config));
    config = base();
    config.handoff_gid = 2147483648U;
    CHECK_TRUE(rejected(config));
    config = base();
    config.handoff_enabled = true;
    config.handoff_dir = "/tmp/probe-\x01-ready";
    CHECK_TRUE(rejected(config));

    // 边界值必须接受。
    probe::SpoolConfig valid = base();
    valid.max_bytes = 1048576;
    valid.segment_bytes = 65536;
    valid.segment_interval_ms = 100;
    valid.retention_ms = 1000;
    valid.min_free_bytes = 0;
    valid.queue_capacity = 1;
    valid.queue_bytes = 1024;
    valid.recovery_interval_ms = 50;
    valid.handoff_gid = 2147483647U;
    NullLogger logger;
    FakeStats stats;
    std::string error;
    std::unique_ptr<probe::ISpool> spool =
        probe::create_spool(valid, logger, stats, error);
    CHECK_TRUE(spool != nullptr);
}

}  // namespace

int main() {
    test_write_and_size_rotation();
    test_retention_eviction();
    test_idle_time_rotation_applies_budget();
    test_idle_time_rotation_applies_retention();
    test_budget_eviction();
    test_queue_overflow_does_not_block();
    test_queue_bytes_limit();
    test_write_failure_degrades_and_recovers();
    test_fsync_failure_discards_segment_counts();
    test_mid_segment_write_failure_counts_discarded_frames();
    test_close_failure_discards_segment();
    test_rename_failure_discards_segment();
    test_segment_open_permission_failure_recovers();
    test_read_only_directory_runtime();
    test_partial_removal_failure_keeps_accounting();
    test_startup_partial_removal_failure_is_retried();
    test_startup_recovery();
    test_restart_recovery_does_not_double_count();
    test_worker_abort_then_stop_start_recovers();
    test_disk_low_pauses_without_backpressure();
    test_short_write_retries();
    test_creates_missing_directory();
    test_capacity_watermark_clamp();
    test_capacity_not_above_reserve_clears_existing_segments();
    test_unavailable_directory();
    test_disabled_spool();
    test_handoff_exposes_completed_segments();
    test_handoff_same_wall_clock_segments_get_monotonic_mtime();
    test_handoff_retention_removes_link_and_segment();
    test_eviction_segment_remove_failure_keeps_link_and_accounting();
    test_eviction_orphan_handoff_link_retry_keeps_accounting();
    test_handoff_startup_reconciliation();
    test_handoff_link_failure_retries();
    test_handoff_gauges_track_links_and_failures();
    test_handoff_disabled_keeps_ready_dir_absent();
    test_handoff_directory_failures();
    test_invalid_config_rejected();

    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("spool tests passed\n");
    return 0;
}
