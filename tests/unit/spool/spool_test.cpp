// spool 模块单元测试（FEAT-02 / issue #68）。
//
// 覆盖：pcap 写入与按大小/时间轮转、保留窗口与预算淘汰、队列溢出（不阻塞 capture）、
// 写/fsync 失败降级与恢复、启动恢复（.part 清理/保留策略/不覆盖已有段）、
// 目录不可用降级、disabled 语义与指标计数。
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

#include <unistd.h>

#include "probe/spool.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"

#include "../../../src/modules/spool/spool_testing.hpp"

namespace {

namespace fs = std::filesystem;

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
    probe::spool_testing::set_writer_stall(false);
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

probe::SpoolConfig base_config(const fs::path& directory) {
    probe::SpoolConfig config;
    config.enabled = true;
    config.path = directory.string();
    config.max_bytes = 1024 * 1024;
    config.segment_bytes = 1024 * 1024;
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

struct Fixture {
    NullLogger logger;
    FakeStats stats;
    std::unique_ptr<probe::ISpool> spool;
};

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
    config.segment_bytes = 256;  // 24 全局头 + 2 条 100B 记录（116B）后轮转
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::vector<std::uint8_t>> frames;
    for (std::uint8_t index = 0; index < 5; ++index) {
        frames.push_back(make_frame(100, index));
        fixture.spool->submit(view_of(frames.back()));
    }
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.frames_written == 5 && gauges.queue_depth == 0;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(5));
    CHECK_EQ(gauges.bytes_written, static_cast<std::uint64_t>(500));
    CHECK_TRUE(gauges.segments_completed >= 2);
    CHECK_EQ(gauges.queue_drops, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.write_errors, static_cast<std::uint64_t>(0));

    const std::vector<fs::path> files = list_segments(directory, ".pcap");
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));
    CHECK_TRUE(files.size() >= 3);
    std::size_t records = 0;
    std::uint8_t expected_seed = 0;
    for (const fs::path& file : files) {
        ParsedSegment parsed;
        CHECK_TRUE(parse_pcap_file(file, parsed));
        records += parsed.records;
        for (const std::vector<std::uint8_t>& payload : parsed.payloads) {
            CHECK_EQ(payload.size(), static_cast<std::size_t>(100));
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
    config.segment_bytes = 150;
    config.segment_interval_ms = 100;
    config.retention_ms = 1000;
    config.max_bytes = 1024 * 1024;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(100, 1);
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() { return fixture.stats.spool().segments_completed >= 1; }));

    // 越过保留窗口后，下一帧触发时间轮转并删除过期段。
    g_wall_us.fetch_add(5000 * 1000, std::memory_order_relaxed);
    g_mono_ms.fetch_add(5000, std::memory_order_relaxed);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        return fixture.stats.spool().segments_evicted_retention >= 1;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_TRUE(gauges.segments_evicted_retention >= 1);
    CHECK_TRUE(gauges.bytes_evicted_retention > 0);
    CHECK_EQ(gauges.segments_evicted_budget, static_cast<std::uint64_t>(0));
    CHECK_TRUE(list_segments(directory, ".pcap").size() <= 1);
    remove_temp_dir(directory);
}

void test_budget_eviction() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("budget");
    probe::SpoolConfig config = base_config(directory);
    config.max_bytes = 300;
    config.segment_bytes = 150;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(100, 2);
    for (int index = 0; index < 4; ++index) {
        fixture.spool->submit(view_of(frame));
    }
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.frames_written == 4 && gauges.segments_evicted_budget >= 1;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_TRUE(gauges.segments_evicted_budget >= 1);
    CHECK_TRUE(gauges.bytes_evicted_budget >= 150);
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

    std::vector<std::uint8_t> frame = make_frame(100, 3);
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
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.queue_depth == 0 && gauges.frames_written == 2;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.frames_written, static_cast<std::uint64_t>(2));
    CHECK_TRUE(gauges.queue_drops >= 38);
    CHECK_TRUE(gauges.queue_drop_bytes >= 3800);
    CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(0));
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
    std::vector<std::uint8_t> frame = make_frame(100, 4);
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
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.frames_written == 2 && gauges.queue_depth == 0;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_TRUE(gauges.disk_recovered_events >= 1);
    CHECK_TRUE(gauges.write_errors >= 1);
    const std::vector<fs::path> files = list_segments(directory, ".pcap");
    CHECK_EQ(files.size(), static_cast<std::size_t>(1));
    ParsedSegment parsed;
    if (files.size() == 1) {
        CHECK_TRUE(parse_pcap_file(files.front(), parsed));
        CHECK_EQ(parsed.records, static_cast<std::size_t>(2));
    }
    remove_temp_dir(directory);
}

void test_fsync_failure_discards_segment() {
    reset_test_environment();
    probe::spool_testing::set_monotonic_clock(&fake_monotonic_clock);
    probe::spool_testing::set_wall_clock(&fake_wall_clock);
    const fs::path directory = make_temp_dir("fsync-error");
    probe::SpoolConfig config = base_config(directory);
    config.segment_bytes = 150;
    config.recovery_interval_ms = 50;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        remove_temp_dir(directory);
        return;
    }

    std::vector<std::uint8_t> frame = make_frame(100, 5);
    probe::spool_testing::set_write_fault(4);  // fsync 失败
    fixture.spool->submit(view_of(frame));
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kWriteError && gauges.fsync_errors >= 1;
    }));
    CHECK_EQ(list_segments(directory, ".part").size(), static_cast<std::size_t>(0));
    CHECK_EQ(fixture.stats.spool().segments_completed, static_cast<std::uint64_t>(0));

    probe::spool_testing::set_write_fault(0);
    g_mono_ms.fetch_add(100, std::memory_order_relaxed);  // 越过 recovery_interval_ms
    CHECK_TRUE(wait_for(
        [&fixture]() { return fixture.stats.spool().state == probe::SpoolState::kNormal; }));
    fixture.spool->stop();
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
    std::vector<std::uint8_t> frame = make_frame(100, 6);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() { return fixture.stats.spool().frames_written == 1; }));
    fixture.spool->stop();

    std::vector<std::uint8_t> recent_after;
    {
        std::ifstream input(recent, std::ios::binary);
        recent_after.assign(std::istreambuf_iterator<char>(input),
                            std::istreambuf_iterator<char>());
    }
    CHECK_TRUE(recent_before == recent_after);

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
        std::vector<std::uint8_t> frame = make_frame(64, 7);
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
    std::vector<std::uint8_t> frame = make_frame(100, 9);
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
    CHECK_TRUE(wait_for([&fixture]() { return fixture.stats.spool().frames_written == 1; }));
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
    std::vector<std::uint8_t> frame = make_frame(100, 10);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.frames_written == 1 && gauges.short_writes >= 1 && gauges.write_errors == 0 &&
               gauges.state == probe::SpoolState::kNormal;
    }));
    fixture.spool->stop();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_TRUE(gauges.short_writes >= 1);
    CHECK_EQ(gauges.write_errors, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.degraded_drops, static_cast<std::uint64_t>(0));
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

    std::vector<std::uint8_t> frame = make_frame(80, 11);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() { return fixture.stats.spool().frames_written == 1; }));
    fixture.spool->stop();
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
    config.segment_bytes = 4096;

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

void test_capacity_not_above_reserve() {
    reset_test_environment();
    probe::spool_testing::set_capacity_bytes_override(1000);
    probe::spool_testing::set_free_bytes_override(5000);
    const fs::path directory = make_temp_dir("zero-budget");
    probe::SpoolConfig config = base_config(directory);
    config.min_free_bytes = 2000;
    config.max_bytes = 1024 * 1024;
    config.segment_bytes = 4096;

    Fixture fixture;
    if (!start_spool(fixture, config)) {
        probe::spool_testing::clear_capacity_bytes_override();
        probe::spool_testing::clear_free_bytes_override();
        remove_temp_dir(directory);
        return;
    }
    // 容量不大于 OS 预留：启动即 disk_low，不写盘。
    std::vector<std::uint8_t> frame = make_frame(64, 12);
    fixture.spool->submit(view_of(frame));
    CHECK_TRUE(wait_for([&fixture]() {
        const probe::SpoolGauges gauges = fixture.stats.spool();
        return gauges.state == probe::SpoolState::kDiskLow && gauges.degraded_drops == 1;
    }));
    fixture.spool->stop();
    probe::spool_testing::clear_capacity_bytes_override();
    probe::spool_testing::clear_free_bytes_override();

    const probe::SpoolGauges gauges = fixture.stats.spool();
    CHECK_EQ(gauges.max_bytes, static_cast<std::uint64_t>(0));
    CHECK_EQ(gauges.watermark_bytes, static_cast<std::uint64_t>(0));
    CHECK_TRUE(gauges.disk_low_events >= 1);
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
    std::vector<std::uint8_t> frame = make_frame(64, 8);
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

void test_invalid_config_rejected() {
    NullLogger logger;
    FakeStats stats;
    std::string error;
    probe::SpoolConfig config;
    config.segment_bytes = config.max_bytes + 1;
    std::unique_ptr<probe::ISpool> spool = probe::create_spool(config, logger, stats, error);
    CHECK_TRUE(spool == nullptr);
    CHECK_FALSE(error.empty());
}

}  // namespace

int main() {
    test_write_and_size_rotation();
    test_retention_eviction();
    test_budget_eviction();
    test_queue_overflow_does_not_block();
    test_write_failure_degrades_and_recovers();
    test_fsync_failure_discards_segment();
    test_startup_recovery();
    test_disk_low_pauses_without_backpressure();
    test_short_write_retries();
    test_creates_missing_directory();
    test_capacity_watermark_clamp();
    test_capacity_not_above_reserve();
    test_unavailable_directory();
    test_disabled_spool();
    test_invalid_config_rejected();

    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("spool tests passed\n");
    return 0;
}
