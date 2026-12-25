// capture 模块单元测试（验收点见 docs/interfaces/04-module-split.md 4.5）。
// 用伪造 INetworkSystem/IPacketSocket 注入帧序列，不需要 root、不需要真实网卡。

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "probe/capture.hpp"
#include "probe/network.hpp"
#include "probe/types.hpp"

namespace {

int g_failures = 0;

void report_failure(const char* file, int line, const std::string& message) {
    std::printf("FAIL %s:%d: %s\n", file, line, message.c_str());
    ++g_failures;
}

#define CHECK_TRUE(expr)                                                        \
    do {                                                                        \
        if (!(expr)) {                                                          \
            report_failure(__FILE__, __LINE__, "expected true: " #expr);        \
        }                                                                       \
    } while (false)

#define CHECK_FALSE(expr)                                                       \
    do {                                                                        \
        if ((expr)) {                                                           \
            report_failure(__FILE__, __LINE__, "expected false: " #expr);       \
        }                                                                       \
    } while (false)

#define CHECK_EQ(actual, expected)                                              \
    do {                                                                        \
        const auto actual_value = (actual);                                     \
        const auto expected_value = (expected);                                 \
        if (!(actual_value == expected_value)) {                                \
            report_failure(__FILE__, __LINE__,                                  \
                           std::string("expected ") + #actual + " == " + #expected); \
        }                                                                       \
    } while (false)

class NullLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string&) override {}
};

struct FakeLink {
    std::uint32_t index = 0;
    std::uint32_t mtu = 1500;
    bool exists = true;
    bool admin_up = true;
};

struct Step {
    enum class Kind { kTimeout, kFrame, kError };
    Kind kind = Kind::kTimeout;
    std::uint32_t ifindex = 0;
    std::size_t length = 0;
    bool truncated = false;
};

class FakeSocket final : public probe::IPacketSocket {
public:
    probe::OpResult bind_result = probe::OpResult::success();
    std::deque<Step> steps;
    std::uint32_t bound_ifindex = 0;
    bool bound = false;

    probe::OpResult bind(std::uint32_t ifindex, std::uint16_t, bool) override {
        bound_ifindex = ifindex;
        bound = true;
        return bind_result;
    }

    probe::RxStatus receive(std::uint8_t* buffer, std::size_t capacity, probe::RxInfo& out,
                            int) override {
        if (steps.empty()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            return probe::RxStatus::kTimeout;
        }
        const Step step = steps.front();
        steps.pop_front();
        switch (step.kind) {
            case Step::Kind::kTimeout:
                return probe::RxStatus::kTimeout;
            case Step::Kind::kError:
                return probe::RxStatus::kError;
            case Step::Kind::kFrame: {
                const std::size_t length = step.length > capacity ? capacity : step.length;
                for (std::size_t index = 0; index < length; ++index) {
                    buffer[index] = 0x5A;
                }
                out.length = length;
                out.ifindex = step.ifindex;
                out.pkttype = 0;
                out.truncated = step.truncated;
                return probe::RxStatus::kFrame;
            }
        }
        return probe::RxStatus::kTimeout;
    }

    probe::SendOutcome send(const std::uint8_t*, std::size_t) override { return {}; }

    void close() override {}
};

class FakeNetwork final : public probe::INetworkSystem {
public:
    std::vector<std::pair<std::string, FakeLink>> links;
    FakeSocket* last_socket = nullptr;
    probe::OpResult next_bind_result = probe::OpResult::success();
    std::vector<std::string> set_up_calls;
    probe::VethOpStatus set_up_status = probe::VethOpStatus::kOk;

    // 需求基线 §8.5 / item 262：offload 查询与关闭。
    probe::OffloadState offload;
    bool offload_query_fails = false;
    bool ignore_disable_offload = false;  // 模拟"设置了但内核没生效"
    probe::OpResult next_disable_offload_result = probe::OpResult::success();
    std::size_t query_offload_calls = 0;
    std::vector<probe::OffloadFeature> disabled_features;

    std::uint32_t interface_index(const std::string& ifname) override {
        for (const auto& entry : links) {
            if (entry.first == ifname) {
                return entry.second.index;
            }
        }
        return 0;
    }

    probe::InterfaceLink query_link(const std::string& ifname) override {
        probe::InterfaceLink out;
        for (const auto& entry : links) {
            if (entry.first == ifname) {
                out.exists = entry.second.exists;
                out.admin_up = entry.second.admin_up;
                out.mtu = entry.second.mtu;
                return out;
            }
        }
        return out;
    }

    std::uint32_t interface_mtu(const std::string& ifname) override {
        for (const auto& entry : links) {
            if (entry.first == ifname) {
                return entry.second.mtu;
            }
        }
        return 0;
    }

    std::vector<std::string> list_interfaces() override {
        std::vector<std::string> names;
        for (const auto& entry : links) {
            names.push_back(entry.first);
        }
        return names;
    }

    std::unique_ptr<probe::IPacketSocket> open_packet_socket(std::string& error) override {
        error.clear();
        auto socket = std::make_unique<FakeSocket>();
        socket->bind_result = next_bind_result;
        last_socket = socket.get();
        return socket;
    }

    probe::OpResult query_offload(const std::string& ifname, probe::OffloadState& out) override {
        ++query_offload_calls;
        if (offload_query_fails) {
            return probe::OpResult::failure(probe::OpStatus::kInternal,
                                            "ethtool query failed: " + ifname + ": EPERM");
        }
        out = offload;
        return probe::OpResult::success();
    }

    probe::OpResult disable_offload(const std::string& ifname,
                                    probe::OffloadFeature feature) override {
        disabled_features.push_back(feature);
        if (!next_disable_offload_result.ok()) {
            return probe::OpResult::failure(next_disable_offload_result.status,
                                            next_disable_offload_result.message + " (" + ifname + ")");
        }
        if (ignore_disable_offload) {
            return probe::OpResult::success();
        }
        switch (feature) {
            case probe::OffloadFeature::kGro:
                offload.gro = false;
                break;
            case probe::OffloadFeature::kLro:
                offload.lro = false;
                break;
            case probe::OffloadFeature::kTso:
                offload.tso = false;
                break;
            case probe::OffloadFeature::kGso:
                offload.gso = false;
                break;
        }
        return probe::OpResult::success();
    }

    probe::VethOpResult create_veth_pair(const std::string&, const std::string&,
                                         const std::string&) override {
        return probe::VethOpResult::success();
    }
    probe::VethOpResult set_mtu(const std::string&, std::uint32_t, const std::string&) override {
        return probe::VethOpResult::success();
    }
    probe::VethOpResult set_up(const std::string& ifname, const std::string&) override {
        set_up_calls.push_back(ifname);
        if (set_up_status != probe::VethOpStatus::kOk) {
            return probe::VethOpResult::failure(set_up_status, "scripted failure");
        }
        for (auto& entry : links) {
            if (entry.first == ifname) {
                entry.second.admin_up = true;
            }
        }
        return probe::VethOpResult::success();
    }

    void add_link(const std::string& name, std::uint32_t index, std::uint32_t mtu) {
        FakeLink link;
        link.index = index;
        link.mtu = mtu;
        links.emplace_back(name, link);
    }
};

struct Harness {
    FakeNetwork network;
    NullLogger logger;

    std::unique_ptr<probe::ICapture> make(const probe::CaptureConfig& config) {
        std::string error;
        std::unique_ptr<probe::ICapture> capture =
            probe::create_capture(config, network, logger, error);
        if (!capture) {
            report_failure(__FILE__, __LINE__, "create_capture failed: " + error);
        }
        return capture;
    }
};

probe::CaptureConfig base_config() {
    probe::CaptureConfig config;
    config.interface_name = "eth0";
    config.snaplen = 65536;
    config.promiscuous = true;
    return config;
}

template <typename Predicate>
bool wait_until(Predicate predicate) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return predicate();
}

void test_open_validation() {
    {
        Harness harness;
        harness.network.add_link("lo", 1, 65536);
        std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
        if (!capture) {
            return;
        }
        const probe::OpResult result = capture->open();
        CHECK_FALSE(result.ok());
        CHECK_EQ(std::string(probe::op_status_name(result.status)),
                 std::string(probe::op_status_name(probe::OpStatus::kInvalidArgument)));
    }
    {
        // snaplen 小于接口 MTU
        Harness harness;
        harness.network.add_link("eth0", 2, 9000);
        probe::CaptureConfig config = base_config();
        config.snaplen = 1500;
        std::unique_ptr<probe::ICapture> capture = harness.make(config);
        if (!capture) {
            return;
        }
        CHECK_FALSE(capture->open().ok());
    }
    {
        // 抓包接口本身在排除列表
        Harness harness;
        harness.network.add_link("eth0", 2, 1500);
        probe::CaptureConfig config = base_config();
        config.exclude_interfaces = {"zeek-out", "eth0"};
        std::unique_ptr<probe::ICapture> capture = harness.make(config);
        if (!capture) {
            return;
        }
        CHECK_FALSE(capture->open().ok());
    }
    {
        // any：候选接口只有 lo → 取不到 MTU
        Harness harness;
        harness.network.add_link("lo", 1, 65536);
        probe::CaptureConfig config = base_config();
        config.interface_name = "any";
        std::unique_ptr<probe::ICapture> capture = harness.make(config);
        if (!capture) {
            return;
        }
        CHECK_FALSE(capture->open().ok());
    }
    {
        // any：取候选最大 MTU，覆盖 jumbo 接口
        Harness harness;
        harness.network.add_link("lo", 1, 65536);
        harness.network.add_link("eth0", 2, 1500);
        harness.network.add_link("eth9", 3, 9000);
        probe::CaptureConfig config = base_config();
        config.interface_name = "any";
        config.snaplen = 8000;  // 小于 9000 → 拒绝
        std::unique_ptr<probe::ICapture> capture = harness.make(config);
        if (!capture) {
            return;
        }
        CHECK_FALSE(capture->open().ok());

        config.snaplen = 9000;
        std::unique_ptr<probe::ICapture> second = harness.make(config);
        if (!second) {
            return;
        }
        CHECK_TRUE(second->open().ok());
    FakeSocket* bound_socket = harness.network.last_socket;
    CHECK_TRUE(bound_socket != nullptr);
    if (bound_socket != nullptr) {
        CHECK_EQ(bound_socket->bound_ifindex, static_cast<std::uint32_t>(0));
    }
    }
}

void test_delivery_exclusion_and_truncation() {
    Harness harness;
    harness.network.add_link("eth0", 1, 1500);
    harness.network.add_link("vethA", 3, 1500);
    probe::CaptureConfig config = base_config();
    config.exclude_interfaces = {"vethA"};
    std::unique_ptr<probe::ICapture> capture = harness.make(config);
    if (!capture) {
        return;
    }
    CHECK_TRUE(capture->open().ok());
    FakeSocket* socket = harness.network.last_socket;
    if (socket == nullptr) {
        return;
    }
    CHECK_EQ(socket->bound_ifindex, static_cast<std::uint32_t>(1));

    std::vector<std::size_t> lengths;
    std::vector<std::uint32_t> ifindexes;
    const auto sink = [&lengths, &ifindexes](probe::FrameView frame) {
        lengths.push_back(frame.size);
        ifindexes.push_back(frame.ifindex);  // FEAT-01：流 key 的 capture 维度
    };

    socket->steps.push_back({Step::Kind::kFrame, 1, 64, false});
    socket->steps.push_back({Step::Kind::kFrame, 3, 64, false});   // 排除接口 → 不交付
    socket->steps.push_back({Step::Kind::kFrame, 1, 32, true});    // 截断 → 丢弃
    socket->steps.push_back({Step::Kind::kFrame, 1, 48, false});

    std::thread runner([&capture, &sink] { capture->run(sink); });
    CHECK_TRUE(wait_until([&lengths] { return lengths.size() == 2; }));
    capture->stop();
    runner.join();

    CHECK_EQ(lengths.size(), static_cast<std::size_t>(2));
    CHECK_EQ(ifindexes.size(), static_cast<std::size_t>(2));
    if (lengths.size() == 2 && ifindexes.size() == 2) {
        CHECK_EQ(lengths[0], static_cast<std::size_t>(64));
        CHECK_EQ(lengths[1], static_cast<std::size_t>(48));
        CHECK_EQ(ifindexes[0], static_cast<std::uint32_t>(1));
        CHECK_EQ(ifindexes[1], static_cast<std::uint32_t>(1));
    }
    capture->close();
    capture->close();  // 幂等
}

void test_exclusions_resolved_periodically() {
    Harness harness;
    harness.network.add_link("eth0", 1, 1500);
    probe::CaptureConfig config = base_config();
    config.exclude_interfaces = {"vethLate"};  // 启动时还不存在
    std::unique_ptr<probe::ICapture> capture = harness.make(config);
    if (!capture) {
        return;
    }
    CHECK_TRUE(capture->open().ok());
    FakeSocket* socket = harness.network.last_socket;
    if (socket == nullptr) {
        return;
    }

    std::size_t delivered = 0;
    const auto sink = [&delivered](probe::FrameView) { ++delivered; };
    std::thread runner([&capture, &sink] { capture->run(sink); });

    socket->steps.push_back({Step::Kind::kFrame, 1, 64, false});
    CHECK_TRUE(wait_until([&delivered] { return delivered == 1; }));

    // veth 后创建：1 秒内被重新解析进排除集合。
    harness.network.add_link("vethLate", 7, 1500);
    CHECK_TRUE(wait_until([&delivered] { return delivered == 1; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(1200));
    socket->steps.push_back({Step::Kind::kFrame, 7, 64, false});
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    CHECK_EQ(delivered, static_cast<std::size_t>(1));

    capture->stop();
    runner.join();
}

void test_receive_error_stops_run() {
    Harness harness;
    harness.network.add_link("eth0", 1, 1500);
    std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
    if (!capture) {
        return;
    }
    CHECK_TRUE(capture->open().ok());
    FakeSocket* socket = harness.network.last_socket;
    if (socket == nullptr) {
        return;
    }
    std::size_t delivered = 0;
    const auto sink = [&delivered](probe::FrameView) { ++delivered; };
    socket->steps.push_back({Step::Kind::kFrame, 1, 64, false});
    socket->steps.push_back({Step::Kind::kError, 0, 0, false});

    std::thread runner([&capture, &sink] { capture->run(sink); });
    // 不可恢复错误必须让 run() 自己返回（不需要 stop()）。
    runner.join();
    CHECK_EQ(delivered, static_cast<std::size_t>(1));
}

void test_run_before_open_returns() {
    Harness harness;
    std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
    if (!capture) {
        return;
    }
    std::size_t delivered = 0;
    capture->run([&delivered](probe::FrameView) { ++delivered; });
    CHECK_EQ(delivered, static_cast<std::size_t>(0));
}

void test_bind_failure_and_invalid_snaplen() {
    {
        Harness harness;
        harness.network.add_link("eth0", 1, 1500);
        harness.network.next_bind_result =
            probe::OpResult::failure(probe::OpStatus::kInternal, "bind: Operation not permitted");
        std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
        if (!capture) {
            return;
        }
        const probe::OpResult result = capture->open();
        CHECK_FALSE(result.ok());
        CHECK_TRUE(result.message.find("bind") != std::string::npos);
    }
    {
        // A59：具体接口 MTU 读不到（0）时不得放行 snaplen 校验
        Harness harness;
        harness.network.add_link("eth0", 1, 0);
        std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
        if (!capture) {
            return;
        }
        const probe::OpResult result = capture->open();
        CHECK_FALSE(result.ok());
        CHECK_TRUE(result.message.find("MTU") != std::string::npos);
    }
    {
        // snaplen 为 0 视为非法
        Harness harness;
        harness.network.add_link("eth0", 1, 1500);
        probe::CaptureConfig config = base_config();
        config.snaplen = 0;
        std::unique_ptr<probe::ICapture> capture = harness.make(config);
        if (!capture) {
            return;
        }
        CHECK_FALSE(capture->open().ok());
    }
}

// 需求基线 §10：抓包接口启动时检测管理态，down 就置 up，已 up 不动设备。
void test_interface_brought_up_when_down() {
    Harness harness;
    harness.network.add_link("eth0", 1, 1500);
    harness.network.links[0].second.admin_up = false;
    std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
    if (!capture) {
        return;
    }
    CHECK_TRUE(capture->open().ok());
    CHECK_EQ(harness.network.set_up_calls.size(), static_cast<std::size_t>(1));
    if (!harness.network.set_up_calls.empty()) {
        CHECK_EQ(harness.network.set_up_calls[0], std::string("eth0"));
    }
    CHECK_TRUE(harness.network.links[0].second.admin_up);
    // 置 up 之后再绑定 socket。
    FakeSocket* bound_socket = harness.network.last_socket;
    CHECK_TRUE(bound_socket != nullptr);
    if (bound_socket != nullptr) {
        CHECK_EQ(bound_socket->bound_ifindex, static_cast<std::uint32_t>(1));
    }
}

void test_interface_already_up_is_not_touched() {
    Harness harness;
    harness.network.add_link("eth0", 1, 1500);  // 默认 admin_up = true
    std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
    if (!capture) {
        return;
    }
    CHECK_TRUE(capture->open().ok());
    CHECK_EQ(harness.network.set_up_calls.size(), static_cast<std::size_t>(0));
}

void test_set_up_failure_fails_open() {
    Harness harness;
    harness.network.add_link("eth0", 1, 1500);
    harness.network.links[0].second.admin_up = false;
    harness.network.set_up_status = probe::VethOpStatus::kPermissionDenied;
    std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
    if (!capture) {
        return;
    }
    const probe::OpResult result = capture->open();
    CHECK_FALSE(result.ok());
    // 错误里必须带接口名与原因。
    CHECK_TRUE(result.message.find("eth0") != std::string::npos);
    CHECK_TRUE(result.message.find("permission_denied") != std::string::npos);
    CHECK_TRUE(harness.network.last_socket == nullptr);  // 没有继续绑定
}

void test_any_interface_skips_up_check() {
    Harness harness;
    harness.network.add_link("lo", 1, 65536);
    harness.network.add_link("eth0", 2, 1500);
    harness.network.links[1].second.admin_up = false;  // 即使有接口 down 也不代管
    probe::CaptureConfig config = base_config();
    config.interface_name = "any";
    std::unique_ptr<probe::ICapture> capture = harness.make(config);
    if (!capture) {
        return;
    }
    CHECK_TRUE(capture->open().ok());
    CHECK_EQ(harness.network.set_up_calls.size(), static_cast<std::size_t>(0));
    FakeSocket* bound_socket = harness.network.last_socket;
    CHECK_TRUE(bound_socket != nullptr);
    if (bound_socket != nullptr) {
        CHECK_EQ(bound_socket->bound_ifindex, static_cast<std::uint32_t>(0));
    }
}

// 需求基线 §8.5 / item 262：启动时关闭 gro/lro/tso/gso 并复读校验。
void test_offload_already_off_is_not_written() {
    Harness harness;
    harness.network.add_link("eth0", 1, 1500);
    std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
    if (!capture) {
        return;
    }
    CHECK_TRUE(capture->open().ok());
    CHECK_EQ(harness.network.query_offload_calls, static_cast<std::size_t>(1));
    CHECK_EQ(harness.network.disabled_features.size(), static_cast<std::size_t>(0));
    CHECK_TRUE(harness.network.last_socket != nullptr);
}

void test_offload_partial_enabled_disables_only_that() {
    Harness harness;
    harness.network.add_link("eth0", 1, 1500);
    harness.network.offload.gro = true;  // 只开 GRO
    std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
    if (!capture) {
        return;
    }
    CHECK_TRUE(capture->open().ok());
    CHECK_EQ(harness.network.disabled_features.size(), static_cast<std::size_t>(1));
    if (!harness.network.disabled_features.empty()) {
        CHECK_TRUE(harness.network.disabled_features[0] == probe::OffloadFeature::kGro);
    }
    CHECK_FALSE(harness.network.offload.gro);
    // 一次查询 + 关闭后一次复读
    CHECK_EQ(harness.network.query_offload_calls, static_cast<std::size_t>(2));
    CHECK_EQ(harness.network.set_up_calls.size(), static_cast<std::size_t>(0));  // 接口本来就 up
    CHECK_TRUE(harness.network.last_socket != nullptr);
}

void test_offload_disable_failure_fails_open() {
    Harness harness;
    harness.network.add_link("eth0", 1, 1500);
    harness.network.offload.gro = true;
    harness.network.next_disable_offload_result =
        probe::OpResult::failure(probe::OpStatus::kInternal, "ethtool -K failed: EPERM");
    std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
    if (!capture) {
        return;
    }
    const probe::OpResult result = capture->open();
    CHECK_FALSE(result.ok());
    CHECK_TRUE(result.message.find("eth0") != std::string::npos);
    CHECK_TRUE(result.message.find("gro") != std::string::npos);
    CHECK_TRUE(harness.network.last_socket == nullptr);  // 未 bind
}

void test_offload_recheck_still_on_fails_open() {
    Harness harness;
    harness.network.add_link("eth0", 1, 1500);
    harness.network.offload.tso = true;
    harness.network.ignore_disable_offload = true;  // 设置成功但内核未生效
    std::unique_ptr<probe::ICapture> capture = harness.make(base_config());
    if (!capture) {
        return;
    }
    const probe::OpResult result = capture->open();
    CHECK_FALSE(result.ok());
    CHECK_TRUE(result.message.find("still enabled") != std::string::npos);
    CHECK_TRUE(result.message.find("tso") != std::string::npos);
    CHECK_TRUE(harness.network.last_socket == nullptr);
}

void test_offload_skipped_for_any_interface() {
    Harness harness;
    harness.network.add_link("lo", 1, 65536);
    harness.network.add_link("eth0", 2, 1500);
    harness.network.offload.gro = true;  // any 时不应被检查/关闭
    probe::CaptureConfig config = base_config();
    config.interface_name = "any";
    std::unique_ptr<probe::ICapture> capture = harness.make(config);
    if (!capture) {
        return;
    }
    CHECK_TRUE(capture->open().ok());
    CHECK_EQ(harness.network.query_offload_calls, static_cast<std::size_t>(0));
    CHECK_EQ(harness.network.disabled_features.size(), static_cast<std::size_t>(0));
    FakeSocket* bound_socket = harness.network.last_socket;
    CHECK_TRUE(bound_socket != nullptr);
    if (bound_socket == nullptr) {
        return;
    }
    CHECK_EQ(bound_socket->bound_ifindex, static_cast<std::uint32_t>(0));
}

}  // namespace

int main() {
    test_open_validation();
    test_delivery_exclusion_and_truncation();
    test_exclusions_resolved_periodically();
    test_receive_error_stops_run();
    test_run_before_open_returns();
    test_bind_failure_and_invalid_snaplen();
    test_interface_brought_up_when_down();
    test_interface_already_up_is_not_touched();
    test_set_up_failure_fails_open();
    test_any_interface_skips_up_check();
    test_offload_already_off_is_not_written();
    test_offload_partial_enabled_disables_only_that();
    test_offload_disable_failure_fails_open();
    test_offload_recheck_still_on_fails_open();
    test_offload_skipped_for_any_interface();

    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("capture: all checks passed\n");
    return 0;
}
