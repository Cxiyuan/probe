// dispatch 模块单元测试（验收点见 docs/interfaces/04-module-split.md 4.4）。
// 全部状态用伪造 INetworkSystem/IPacketSocket + check_once() 确定性触发，不用 sleep 轮询状态；
// 只有"帧是否真的被发出去"这类跨线程断言才做有上限的短暂轮询。

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "../../../src/modules/dispatch/clock_hook.hpp"

#include "probe/dispatch.hpp"
#include "probe/network.hpp"
#include "probe/stats.hpp"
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

// 记录日志，用于断言"进入 kSendFailing 必须打 error 日志 + 限频"（item 338）。
class CapturingLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel level, const std::string& message) override {
        std::lock_guard<std::mutex> guard(mutex_);
        entries_.emplace_back(level, message);
    }

    std::size_t count(probe::LogLevel level, const std::string& needle) const {
        std::lock_guard<std::mutex> guard(mutex_);
        std::size_t total = 0;
        for (const auto& entry : entries_) {
            if (entry.first == level && entry.second.find(needle) != std::string::npos) {
                ++total;
            }
        }
        return total;
    }

    std::size_t count_any_level(const std::string& needle) const {
        std::lock_guard<std::mutex> guard(mutex_);
        std::size_t total = 0;
        for (const auto& entry : entries_) {
            if (entry.second.find(needle) != std::string::npos) {
                ++total;
            }
        }
        return total;
    }

private:
    mutable std::mutex mutex_;
    std::vector<std::pair<probe::LogLevel, std::string>> entries_;
};

struct FakeLink {
    std::uint32_t index = 0;
    bool exists = false;
    bool admin_up = false;
    bool carrier = false;
    bool peer_resolved = false;
    std::string peer_name;
    std::uint32_t mtu = 1500;
};

class FakeSocket final : public probe::IPacketSocket {
public:
    probe::OpResult bind_result = probe::OpResult::success();
    std::deque<probe::SendStatus> scripted;
    std::vector<std::size_t> sent_sizes;
    std::uint32_t bound_ifindex = 0;

    probe::OpResult bind(std::uint32_t ifindex, std::uint16_t, bool) override {
        bound_ifindex = ifindex;
        return bind_result;
    }

    probe::RxStatus receive(std::uint8_t*, std::size_t, probe::RxInfo&, int) override {
        return probe::RxStatus::kTimeout;
    }

    probe::SendOutcome send(const std::uint8_t* data, std::size_t length) override {
        probe::SendOutcome outcome;
        if (data != nullptr) {
            sent_sizes.push_back(length);
        }
        if (!scripted.empty()) {
            outcome.status = scripted.front();
            scripted.pop_front();
        }
        return outcome;
    }

    void close() override {}
};

class FakeNetwork final : public probe::INetworkSystem {
public:
    std::map<std::string, FakeLink> links;
    std::map<std::string, FakeLink> netns_links;  // 容器 netns 内的对端
    std::vector<std::string> create_calls;
    std::vector<std::string> set_mtu_calls;
    std::vector<std::string> set_up_calls;
    std::vector<FakeSocket*> sockets;

    probe::VethOpStatus create_status = probe::VethOpStatus::kOk;
    probe::VethOpStatus set_mtu_status = probe::VethOpStatus::kOk;
    probe::VethOpStatus set_up_status = probe::VethOpStatus::kOk;
    // netns 内对端配置的独立故障注入（不影响宿主侧本端配置）。
    probe::VethOpStatus netns_set_mtu_status = probe::VethOpStatus::kOk;
    probe::VethOpStatus netns_set_up_status = probe::VethOpStatus::kOk;

    std::uint32_t next_index = 100;

    std::uint32_t interface_index(const std::string& ifname) override {
        const auto iterator = links.find(ifname);
        if (iterator == links.end() || !iterator->second.exists) {
            return 0;
        }
        if (iterator->second.index != 0) {
            return iterator->second.index;
        }
        // 未显式指定 ifindex 的设备给一个稳定非零值（FNV-1a），避免用例里漏填导致误判。
        std::uint32_t hash = 2166136261u;
        for (char ch : ifname) {
            hash ^= static_cast<unsigned char>(ch);
            hash *= 16777619u;
        }
        return (hash % 60000u) + 1u;
    }

    probe::InterfaceLink query_link(const std::string& ifname) override {
        probe::InterfaceLink out;
        const auto iterator = links.find(ifname);
        if (iterator == links.end() || !iterator->second.exists) {
            return out;
        }
        out.exists = true;
        out.admin_up = iterator->second.admin_up;
        out.carrier = iterator->second.carrier;
        out.peer_resolved = iterator->second.peer_resolved;
        out.peer_name = iterator->second.peer_name;
        out.mtu = iterator->second.mtu;
        return out;
    }

    std::uint32_t interface_mtu(const std::string& ifname) override {
        const auto iterator = links.find(ifname);
        return iterator == links.end() ? 0 : iterator->second.mtu;
    }

    std::vector<std::string> list_interfaces() override {
        std::vector<std::string> names;
        for (const auto& entry : links) {
            names.push_back(entry.first);
        }
        return names;
    }

    bool fail_open_packet_socket = false;
    std::function<void()> on_open_packet_socket;
    std::function<void()> on_set_mtu;

    std::unique_ptr<probe::IPacketSocket> open_packet_socket(std::string& error) override {
        error.clear();
        if (fail_open_packet_socket) {
            error = "open_packet_socket: Operation not permitted";
            return nullptr;
        }
        if (on_open_packet_socket) {
            std::function<void()> hook = std::move(on_open_packet_socket);
            on_open_packet_socket = nullptr;
            hook();
        }
        auto socket = std::make_unique<FakeSocket>();
        sockets.push_back(socket.get());
        return socket;
    }

    probe::VethOpResult create_veth_pair(const std::string& local, const std::string& peer,
                                         const std::string& netns) override {
        create_calls.push_back(local + "|" + peer +
                               (netns.empty() ? std::string() : "@" + netns));
        if (create_status != probe::VethOpStatus::kOk) {
            return probe::VethOpResult::failure(create_status, "scripted failure");
        }
        FakeLink local_link;
        local_link.exists = true;
        local_link.index = next_index++;
        FakeLink peer_link;
        peer_link.exists = true;
        peer_link.index = next_index++;
        if (netns.empty()) {
            local_link.peer_resolved = true;
            local_link.peer_name = peer;
            peer_link.peer_resolved = true;
            peer_link.peer_name = local;
            links[local] = local_link;
            links[peer] = peer_link;
        } else {
            // 对端在容器 netns：宿主侧解析不到 peer 名，links 里只有本端。
            local_link.peer_resolved = false;
            peer_link.peer_resolved = false;
            links[local] = local_link;
            netns_links[peer] = peer_link;
        }
        return probe::VethOpResult::success();
    }

    probe::VethOpResult set_mtu(const std::string& ifname, std::uint32_t mtu,
                                const std::string& netns) override {
        set_mtu_calls.push_back(ifname + "=" + std::to_string(mtu) +
                                (netns.empty() ? std::string() : "@" + netns));
        if (netns.empty()) {
            if (set_mtu_status != probe::VethOpStatus::kOk) {
                return probe::VethOpResult::failure(set_mtu_status, "scripted failure");
            }
        } else if (netns_set_mtu_status != probe::VethOpStatus::kOk) {
            return probe::VethOpResult::failure(netns_set_mtu_status, "scripted failure");
        }
        auto& table = netns.empty() ? links : netns_links;
        const auto iterator = table.find(ifname);
        if (iterator != table.end()) {
            iterator->second.mtu = mtu;
        }
        if (netns.empty() && on_set_mtu) {
            std::function<void()> hook = std::move(on_set_mtu);
            on_set_mtu = nullptr;
            hook();
        }
        return probe::VethOpResult::success();
    }

    probe::VethOpResult set_up(const std::string& ifname, const std::string& netns) override {
        set_up_calls.push_back(ifname + (netns.empty() ? std::string() : "@" + netns));
        if (netns.empty()) {
            if (set_up_status != probe::VethOpStatus::kOk) {
                return probe::VethOpResult::failure(set_up_status, "scripted failure");
            }
        } else if (netns_set_up_status != probe::VethOpStatus::kOk) {
            return probe::VethOpResult::failure(netns_set_up_status, "scripted failure");
        }
        auto& table = netns.empty() ? links : netns_links;
        const auto iterator = table.find(ifname);
        if (iterator != table.end()) {
            iterator->second.admin_up = true;
        }
        return probe::VethOpResult::success();
    }

    void remove_link(const std::string& ifname) {
        links.erase(ifname);
    }

    std::size_t opened_sockets() const {
        return sockets.size();
    }

    void set_carrier(const std::string& ifname, bool carrier) {
        const auto iterator = links.find(ifname);
        if (iterator != links.end()) {
            iterator->second.carrier = carrier;
        }
    }

    void preinstall_pair(const std::string& local, const std::string& peer, std::uint32_t mtu) {
        FakeLink local_link;
        local_link.index = next_index++;
        local_link.exists = true;
        local_link.admin_up = true;
        local_link.peer_resolved = true;
        local_link.peer_name = peer;
        local_link.mtu = mtu;
        FakeLink peer_link;
        peer_link.index = next_index++;
        peer_link.exists = true;
        peer_link.admin_up = true;
        peer_link.peer_resolved = true;
        peer_link.peer_name = local;
        peer_link.mtu = mtu;
        links[local] = local_link;
        links[peer] = peer_link;
    }

    FakeSocket* socket(std::size_t index) const {
        return index < sockets.size() ? sockets[index] : nullptr;
    }
};

struct Harness {
    FakeNetwork network;
    NullLogger logger;
    CapturingLogger capture;
    std::unique_ptr<probe::IStats> stats;

    Harness() {
        std::string error;
        stats = probe::create_stats(logger, error);
    }

    std::unique_ptr<probe::IDispatch> make_logged(const probe::DispatchConfig& config) {
        std::string error;
        std::unique_ptr<probe::IDispatch> dispatch =
            probe::create_dispatch(config, network, *stats, capture, error);
        if (!dispatch) {
            report_failure(__FILE__, __LINE__, "create_dispatch failed: " + error);
        }
        return dispatch;
    }

    std::unique_ptr<probe::IDispatch> make(const probe::DispatchConfig& config) {
        std::string error;
        std::unique_ptr<probe::IDispatch> dispatch =
            probe::create_dispatch(config, network, *stats, logger, error);
        if (!dispatch) {
            report_failure(__FILE__, __LINE__, "create_dispatch failed: " + error);
        }
        return dispatch;
    }
};

probe::DispatchConfig base_config() {
    probe::DispatchConfig config;
    config.health_interval_ms = 3600000;  // 让 health 线程在用例期间不主动跑，避免与 check_once 竞争
    config.queue_capacity = 64;
    return config;
}

// 发送完成的信号来自假 socket（send() 内部即记账），而 stats 的 on_sent/on_mtu_error
// 是在 send() 返回之后才调用。直接读 snapshot 会偶发少 1 帧（item: dispatch-repeat 第 4 轮
// 失败就属于这一类），所以统计类断言前必须先等"某一时刻的快照满足条件"，仍带 2 秒上限。
template <typename Predicate>
bool wait_for_stats(Harness& harness, Predicate predicate) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate(harness.stats->snapshot())) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return predicate(harness.stats->snapshot());
}

template <typename Predicate>
bool wait_until(Predicate predicate) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return predicate();
}

std::vector<std::uint8_t> make_frame(std::size_t size) {
    std::vector<std::uint8_t> frame(size, 0xAB);
    return frame;
}

probe::FrameView view_of(const std::vector<std::uint8_t>& frame) {
    probe::FrameView view;
    view.data = frame.data();
    view.size = frame.size();
    return view;
}

// ---------- ensure 与状态机 ----------

void test_ensure_creates_pair_and_configures_local_only() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.resolved_veth_mtu = 9000;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();

    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(1));
    CHECK_EQ(harness.network.create_calls[0], std::string("zeek-out|zeek-in"));
    // 未配置 netns：创建成对，管理只到本端（1 次 set_mtu、1 次 set_up）。
    CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(1));
    CHECK_EQ(harness.network.set_mtu_calls[0], std::string("zeek-out=9000"));
    CHECK_EQ(harness.network.set_up_calls.size(), static_cast<std::size_t>(1));
    CHECK_EQ(harness.network.set_up_calls[0], std::string("zeek-out"));
    // 对端保持创建后的原状：MTU 未改、未 up。
    CHECK_EQ(harness.network.links["zeek-in"].mtu, static_cast<std::uint32_t>(1500));
    CHECK_FALSE(harness.network.links["zeek-in"].admin_up);

    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(status.created_by_program);
    CHECK_FALSE(status.peer_up_seen);
    CHECK_EQ(status.effective_mtu, static_cast<std::uint32_t>(9000));
    // 伪造 network 不模拟内核的 carrier 传播（真实环境中两端 up 后 carrier 即为 1，
    // 由非阻塞 e2e job 覆盖）；这里专门验证"本次建链且从未见过 up → kPeerWaitUp"这一支。
    CHECK_TRUE(status.state == probe::EngineState::kPeerWaitUp);
    CHECK_FALSE(dispatch->any_available());
}

void test_carrier_up_becomes_available() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(status.state == probe::EngineState::kAvailable);
    CHECK_TRUE(status.peer_up_seen);
    CHECK_TRUE(status.available());
    CHECK_TRUE(dispatch->any_available());
}

void test_reused_pair_is_not_touched() {
    Harness harness;
    harness.network.preinstall_pair("zeek-out", "zeek-in", 1500);
    probe::DispatchConfig config = base_config();
    config.resolved_veth_mtu = 9000;
    config.create_veth = false;  // 只验证"复用不改动"
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();

    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(0));
    CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(0));
    CHECK_EQ(harness.network.set_up_calls.size(), static_cast<std::size_t>(0));
    CHECK_EQ(harness.network.links["zeek-in"].mtu, static_cast<std::uint32_t>(1500));

    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_FALSE(status.created_by_program);
    CHECK_EQ(status.effective_mtu, static_cast<std::uint32_t>(1500));
    // 复用链路永远不进 kPeerWaitUp。
    CHECK_TRUE(status.state == probe::EngineState::kPeerDown);
}

void test_peer_conflict_detected() {
    Harness harness;
    harness.network.preinstall_pair("zeek-out", "zeek-in", 1500);
    harness.network.links["zeek-out"].peer_name = "someone-else0";
    probe::DispatchConfig config = base_config();
    config.create_veth = false;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kPeerMissing);
}

void test_create_disabled_reports_local_missing() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.create_veth = false;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(0));
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kLocalMissing);
    CHECK_FALSE(dispatch->any_available());
}

void test_peer_name_taken_blocks_creation() {
    Harness harness;
    FakeLink occupied;
    occupied.index = 40;
    occupied.exists = true;
    occupied.admin_up = true;
    harness.network.links["zeek-in"] = occupied;
    probe::DispatchConfig config = base_config();
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    // zeek 的对端名被占 → 不创建，该路降级。
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(0));
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kLocalMissing);
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).veth_status ==
               probe::VethOpStatus::kNameConflict);
}

void test_admin_down_and_carrier_loss() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();  // 先建链，再让链路 up
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);

    // 见过 up 之后掉 carrier → kPeerDown，不是 kPeerWaitUp。
    harness.network.set_carrier("zeek-out", false);
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kPeerDown);

    // 本端被管理性 down → kPeerDown。
    harness.network.links["zeek-out"].admin_up = false;
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kPeerDown);
}

void test_create_failure_degrades_engine() {
    Harness harness;
    harness.network.create_status = probe::VethOpStatus::kPermissionDenied;
    probe::DispatchConfig config = base_config();
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    const probe::OpResult started = dispatch->start();
    CHECK_TRUE(started.ok());  // 建链失败不是启动错误
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kLocalMissing);
    CHECK_FALSE(dispatch->any_available());
    dispatch->stop();
}

// ---------- netns 直挂（v1.4.0） ----------

void test_netns_creates_peer_inside_and_configures_both() {
    Harness harness;
    std::string target = "zeek-netns";
    probe::DispatchConfig config = base_config();
    config.resolved_veth_mtu = 9000;
    config.netns_target_provider =
        [&target](std::string& out, std::string&) {
            out = target;
            return true;
        };
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();

    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(1));
    CHECK_EQ(harness.network.create_calls[0], std::string("zeek-out|zeek-in@zeek-netns"));
    // 对端不在宿主 netns：宿主 links 里只有本端，对端在 netns_links。
    CHECK_TRUE(harness.network.links.find("zeek-in") == harness.network.links.end());
    CHECK_EQ(harness.network.netns_links.size(), static_cast<std::size_t>(1));
    CHECK_EQ(harness.network.netns_links["zeek-in"].mtu, static_cast<std::uint32_t>(9000));
    CHECK_TRUE(harness.network.netns_links["zeek-in"].admin_up);
    CHECK_TRUE(harness.network.links["zeek-out"].admin_up);

    CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(2));
    CHECK_EQ(harness.network.set_mtu_calls[0], std::string("zeek-out=9000"));
    CHECK_EQ(harness.network.set_mtu_calls[1], std::string("zeek-in=9000@zeek-netns"));
    CHECK_EQ(harness.network.set_up_calls.size(), static_cast<std::size_t>(2));
    CHECK_EQ(harness.network.set_up_calls[0], std::string("zeek-out"));
    CHECK_EQ(harness.network.set_up_calls[1], std::string("zeek-in@zeek-netns"));

    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(status.created_by_program);
    CHECK_TRUE(status.peer_in_netns);
    CHECK_FALSE(status.peer_up_seen);
    CHECK_EQ(status.effective_mtu, static_cast<std::uint32_t>(9000));
    CHECK_TRUE(status.state == probe::EngineState::kPeerWaitUp);
    CHECK_TRUE(status.detail.find("container netns") != std::string::npos);
    CHECK_FALSE(dispatch->any_available());
}

void test_netns_target_unavailable_retries() {
    Harness harness;
    std::string target = "4242";
    bool available = false;
    probe::DispatchConfig config = base_config();
    config.resolved_veth_mtu = 9000;
    config.netns_target_provider =
        [&target, &available](std::string& out, std::string& error) {
            if (!available) {
                error = "cannot read netns pidfile";
                return false;
            }
            out = target;
            return true;
        };
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(0));
    const probe::EngineStatus missing = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(missing.state == probe::EngineState::kLocalMissing);
    CHECK_TRUE(missing.veth_status == probe::VethOpStatus::kNetnsUnavailable);
    CHECK_TRUE(missing.detail.find("netns target unavailable") != std::string::npos);

    available = true;
    dispatch->check_once();
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(1));
    CHECK_EQ(harness.network.create_calls[0], std::string("zeek-out|zeek-in@4242"));
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).peer_in_netns);
}

// 跨 netns 的 peer 名在宿主不可解析属正常现象，不得误报 kPeerMissing。
void test_netns_carrier_down_is_not_peer_missing() {
    Harness harness;
    std::string target = "4242";
    probe::DispatchConfig config = base_config();
    config.netns_target_provider =
        [&target](std::string& out, std::string&) {
            out = target;
            return true;
        };
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state ==
               probe::EngineState::kPeerWaitUp);

    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state ==
               probe::EngineState::kAvailable);

    harness.network.set_carrier("zeek-out", false);
    dispatch->check_once();
    const probe::EngineStatus dropped = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(dropped.state == probe::EngineState::kPeerDown);
    CHECK_TRUE(dropped.peer_up_seen);
}

void test_netns_recreates_pair_after_netns_death() {
    Harness harness;
    std::string target = "1111";
    probe::DispatchConfig config = base_config();
    config.resolved_veth_mtu = 9000;
    config.netns_target_provider =
        [&target](std::string& out, std::string&) {
            out = target;
            return true;
        };
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(1));

    // 容器 netns 消亡：内核会连本端一起删除。
    harness.network.remove_link("zeek-out");
    harness.network.netns_links.clear();
    target = "2222";
    dispatch->check_once();
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(2));
    CHECK_EQ(harness.network.create_calls[1], std::string("zeek-out|zeek-in@2222"));
    CHECK_EQ(harness.network.netns_links.size(), static_cast<std::size_t>(1));
    CHECK_EQ(harness.network.netns_links["zeek-in"].mtu, static_cast<std::uint32_t>(9000));
    CHECK_TRUE(harness.network.netns_links["zeek-in"].admin_up);
    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(status.created_by_program);
    CHECK_TRUE(status.peer_in_netns);
    CHECK_FALSE(status.peer_up_seen);
}

void test_netns_peer_config_retries_without_rebuilding() {
    Harness harness;
    std::string target = "4242";
    probe::DispatchConfig config = base_config();
    config.resolved_veth_mtu = 9000;
    config.netns_target_provider =
        [&target](std::string& out, std::string&) {
            out = target;
            return true;
        };
    harness.network.netns_set_up_status = probe::VethOpStatus::kIoError;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(1));
    CHECK_FALSE(harness.network.netns_links["zeek-in"].admin_up);
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).veth_status ==
               probe::VethOpStatus::kIoError);
    const std::size_t up_calls = harness.network.set_up_calls.size();

    harness.network.netns_set_up_status = probe::VethOpStatus::kOk;
    dispatch->check_once();
    // 不重建，只重试对端配置。
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(1));
    CHECK_TRUE(harness.network.set_up_calls.size() > up_calls);
    CHECK_TRUE(harness.network.netns_links["zeek-in"].admin_up);
}

void test_netns_mtu_recovery_raises_both_ends() {
    Harness harness;
    std::string target = "4242";
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 1;
    config.veth_mtu = 0;
    config.resolved_veth_mtu = 1500;
    config.inherit_mtu_provider = [] { return static_cast<std::uint32_t>(9000); };
    config.netns_target_provider =
        [&target](std::string& out, std::string&) {
            out = target;
            return true;
        };
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    FakeSocket* socket = harness.network.socket(0);
    if (socket == nullptr) {
        dispatch->stop();
        return;
    }
    socket->scripted.push_back(probe::SendStatus::kPayloadTooLarge);
    const std::vector<std::uint8_t> frame = make_frame(9000);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([socket] { return socket->sent_sizes.size() == 1; }));

    harness.network.set_mtu_calls.clear();
    dispatch->check_once();
    // 先升对端、再升本端，避免本端大于对端的丢包窗口。
    CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(2));
    if (harness.network.set_mtu_calls.size() == 2) {
        CHECK_EQ(harness.network.set_mtu_calls[0], std::string("zeek-in=9000@4242"));
        CHECK_EQ(harness.network.set_mtu_calls[1], std::string("zeek-out=9000"));
    }
    CHECK_EQ(harness.network.netns_links["zeek-in"].mtu, static_cast<std::uint32_t>(9000));
    CHECK_EQ(harness.network.links["zeek-out"].mtu, static_cast<std::uint32_t>(9000));
    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(status.state == probe::EngineState::kAvailable);
    CHECK_EQ(status.effective_mtu, static_cast<std::uint32_t>(9000));
    CHECK_EQ(status.mtu_errors, static_cast<std::uint64_t>(0));
    dispatch->stop();
}

// ---------- 发送与计数 ----------

void test_send_paths_and_counters() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 2;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    FakeSocket* zeek_socket = harness.network.socket(0);
    CHECK_TRUE(zeek_socket != nullptr);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }

    const std::vector<std::uint8_t> frame = make_frame(64);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 1; }));
    // send() 记账早于 on_sent：等 stats 追上再断言，避免偶发少 1（dispatch-repeat 的 flake）。
    const bool first_settled = wait_for_stats(
        harness, [](const probe::StatsSnapshot& current) {
            return current.engines[0].sent.packets >= 1;
        });
    CHECK_TRUE(first_settled);
    probe::StatsSnapshot snapshot = harness.stats->snapshot();
    CHECK_EQ(snapshot.engines[0].sent.packets, static_cast<std::uint64_t>(1));
    CHECK_EQ(snapshot.engines[0].sent.bytes, static_cast<std::uint64_t>(64));
    CHECK_EQ(snapshot.accepted.packets, static_cast<std::uint64_t>(1));

    // kWouldBlock：计 send_error，但不降级。
    zeek_socket->scripted.push_back(probe::SendStatus::kWouldBlock);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 2; }));
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);

    // EMSGSIZE 单列 mtu_errors，不计入 send_errors；连续达阈值 → kMtuMismatch。
    zeek_socket->scripted.push_back(probe::SendStatus::kPayloadTooLarge);
    zeek_socket->scripted.push_back(probe::SendStatus::kPayloadTooLarge);
    dispatch->submit(view_of(frame));
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 4; }));
    dispatch->check_once();
    const bool mtu_settled = wait_for_stats(
        harness, [](const probe::StatsSnapshot& current) {
            return current.engines[0].mtu_errors.packets >= 2 &&
                   current.engines[0].send_errors.packets >= 1;
        });
    CHECK_TRUE(mtu_settled);
    snapshot = harness.stats->snapshot();
    CHECK_EQ(snapshot.engines[0].mtu_errors.packets, static_cast<std::uint64_t>(2));
    CHECK_EQ(snapshot.engines[0].send_errors.packets, static_cast<std::uint64_t>(1));
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kMtuMismatch);
    CHECK_EQ(dispatch->status(probe::Engine::kZeek).mtu_errors, static_cast<std::uint64_t>(2));
    dispatch->stop();
}

void test_link_errors_reach_send_failing() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 2;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }
    const std::vector<std::uint8_t> frame = make_frame(80);
    zeek_socket->scripted.push_back(probe::SendStatus::kLinkError);
    zeek_socket->scripted.push_back(probe::SendStatus::kLinkError);
    dispatch->submit(view_of(frame));
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 2; }));
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kSendFailing);
    CHECK_FALSE(dispatch->status(probe::Engine::kZeek).available());
    dispatch->stop();
}

void test_unavailable_engine_drops_as_all_down() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    const std::vector<std::uint8_t> frame = make_frame(50);
    dispatch->submit(view_of(frame));
    FakeSocket* zeek_socket = harness.network.socket(0);
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket != nullptr && zeek_socket->sent_sizes.size() == 1; }));
    CHECK_TRUE(wait_for_stats(harness, [](const probe::StatsSnapshot& current) {
        return current.engines[0].sent.packets >= 1;
    }));

    // 唯一一路不可用 → 新帧在 submit 入口即计入 all_down_drops。
    harness.network.set_carrier("zeek-out", false);
    dispatch->check_once();
    CHECK_FALSE(dispatch->any_available());
    const std::uint64_t before = harness.stats->snapshot().all_down_drops.packets;
    dispatch->submit(view_of(frame));
    const probe::StatsSnapshot snapshot = harness.stats->snapshot();
    CHECK_EQ(snapshot.all_down_drops.packets, before + 1);
    CHECK_EQ(snapshot.engines[0].sent.packets, static_cast<std::uint64_t>(1));
    CHECK_EQ(snapshot.engines[0].unavailable_drops.packets, static_cast<std::uint64_t>(0));
    dispatch->stop();
}

void test_all_down_and_queue_limits() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.create_veth = false;  // 唯一一路不存在 → 全不可用
    config.queue_capacity = 1;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    const std::vector<std::uint8_t> frame = make_frame(40);
    dispatch->submit(view_of(frame));
    probe::StatsSnapshot snapshot = harness.stats->snapshot();
    CHECK_EQ(snapshot.all_down_drops.packets, static_cast<std::uint64_t>(1));
    CHECK_EQ(snapshot.accepted.packets, static_cast<std::uint64_t>(0));

    // 队列满：不启动 worker（不 start），唯一一路可用，容量 1 → 1 条入队，其余丢弃。
    harness.network.preinstall_pair("zeek-out", "zeek-in", 1500);
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    CHECK_TRUE(dispatch->any_available());
    dispatch->submit(view_of(frame));
    dispatch->submit(view_of(frame));
    dispatch->submit(view_of(frame));
    snapshot = harness.stats->snapshot();
    CHECK_EQ(snapshot.accepted.packets, static_cast<std::uint64_t>(1));
    CHECK_EQ(snapshot.queue_drops.packets, static_cast<std::uint64_t>(2));

    // 停机后 submit 仍被调用 → 计 queue_drops（不冒充 all_down）。
    const probe::OpResult started = dispatch->start();
    CHECK_TRUE(started.ok());
    dispatch->stop();
    const std::uint64_t before = harness.stats->snapshot().queue_drops.packets;
    dispatch->submit(view_of(frame));
    CHECK_EQ(harness.stats->snapshot().queue_drops.packets, before + 1);
}

void test_mtu_recovery_grows_local_only() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 1;
    config.veth_mtu = 0;  // 继承模式
    config.resolved_veth_mtu = 1500;
    config.inherit_mtu_provider = [] { return static_cast<std::uint32_t>(9000); };
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }
    zeek_socket->scripted.push_back(probe::SendStatus::kPayloadTooLarge);
    const std::vector<std::uint8_t> frame = make_frame(9000);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 1; }));

    harness.network.set_mtu_calls.clear();
    dispatch->check_once();
    // 恢复只升本端，状态回到可用、mtu_errors 清零。
    CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(1));
    if (!harness.network.set_mtu_calls.empty()) {
        CHECK_EQ(harness.network.set_mtu_calls[0], std::string("zeek-out=9000"));
    }
    CHECK_EQ(harness.network.links["zeek-in"].mtu, static_cast<std::uint32_t>(1500));
    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(status.state == probe::EngineState::kAvailable);
    CHECK_EQ(status.effective_mtu, static_cast<std::uint32_t>(9000));
    CHECK_EQ(status.mtu_errors, static_cast<std::uint64_t>(0));
    dispatch->stop();
}

void test_explicit_mtu_disables_recovery() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 1;
    config.veth_mtu = 1500;  // 显式值：程序不推翻人的决定
    config.resolved_veth_mtu = 1500;
    config.inherit_mtu_provider = [] { return static_cast<std::uint32_t>(9000); };
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }
    zeek_socket->scripted.push_back(probe::SendStatus::kPayloadTooLarge);
    const std::vector<std::uint8_t> frame = make_frame(9000);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 1; }));

    harness.network.set_mtu_calls.clear();
    dispatch->check_once();
    CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(0));
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kMtuMismatch);
    dispatch->stop();
}

void test_invalid_config_rejected() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.queue_capacity = 0;
    std::string error;
    std::unique_ptr<probe::IDispatch> dispatch =
        probe::create_dispatch(config, harness.network, *harness.stats, harness.logger, error);
    CHECK_TRUE(dispatch == nullptr);
    CHECK_FALSE(error.empty());
}

// ---------- 结构化 veth 状态（EngineStatus.veth_status） ----------

void test_veth_status_is_structured() {
    // 建链无权限
    {
        Harness harness;
        harness.network.create_status = probe::VethOpStatus::kPermissionDenied;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(base_config());
        if (!dispatch) {
            return;
        }
        dispatch->check_once();
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).veth_status ==
                   probe::VethOpStatus::kPermissionDenied);
    }
    // 设 MTU 失败：记录 io_error，且因提前返回而没有执行 set_up
    {
        Harness harness;
        harness.network.set_mtu_status = probe::VethOpStatus::kIoError;
        probe::DispatchConfig config = base_config();
        config.resolved_veth_mtu = 9000;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
        if (!dispatch) {
            return;
        }
        dispatch->check_once();
        const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
        CHECK_TRUE(status.created_by_program);
        CHECK_TRUE(status.veth_status == probe::VethOpStatus::kIoError);
        // set_mtu 失败即返回：两端都没有被置 up。
        CHECK_FALSE(harness.network.links["zeek-out"].admin_up);
        CHECK_FALSE(harness.network.links["zeek-in"].admin_up);
    }
    // 置 up 失败
    {
        Harness harness;
        harness.network.set_up_status = probe::VethOpStatus::kUnsupported;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(base_config());
        if (!dispatch) {
            return;
        }
        dispatch->check_once();
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).veth_status ==
                   probe::VethOpStatus::kUnsupported);
    }
    // 对端名字被占用
    {
        Harness harness;
        FakeLink occupied;
        occupied.exists = true;
        occupied.admin_up = true;
        harness.network.links["zeek-in"] = occupied;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(base_config());
        if (!dispatch) {
            return;
        }
        dispatch->check_once();
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).veth_status ==
                   probe::VethOpStatus::kNameConflict);
    }
    // 失败后成功 → 复位 kOk
    {
        Harness harness;
        harness.network.create_status = probe::VethOpStatus::kIoError;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(base_config());
        if (!dispatch) {
            return;
        }
        dispatch->check_once();
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).veth_status ==
                   probe::VethOpStatus::kIoError);
        harness.network.create_status = probe::VethOpStatus::kOk;
        dispatch->check_once();
        const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
        CHECK_TRUE(status.created_by_program);
        CHECK_TRUE(status.veth_status == probe::VethOpStatus::kOk);
    }
}

// 只有一端存在：不重建、不删除、不改动，该路降级。
void test_single_end_present_is_not_rebuilt() {
    Harness harness;
    // 只装本端，对端不存在且 iflink 不可解析。
    FakeLink only_local;
    only_local.index = 30;
    only_local.exists = true;
    only_local.admin_up = true;
    only_local.carrier = false;
    only_local.peer_resolved = false;
    only_local.mtu = 1500;
    harness.network.links["zeek-out"] = only_local;

    probe::DispatchConfig config = base_config();
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();

    // 不重建 pair，不改 MTU/up，也不删除。
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(0));
    CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(0));
    CHECK_EQ(harness.network.set_up_calls.size(), static_cast<std::size_t>(0));
    CHECK_TRUE(harness.network.links.find("zeek-in") == harness.network.links.end());
    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_FALSE(status.available());
    CHECK_FALSE(status.created_by_program);
}

// §9.2 第 2 步：peer 不可解析（跨 netns）且 carrier=0 → kPeerMissing。
void test_unresolvable_peer_down_is_peer_missing() {
    Harness harness;
    FakeLink local_link;
    local_link.exists = true;
    local_link.admin_up = true;
    local_link.carrier = false;
    local_link.peer_resolved = false;
    local_link.index = 10;
    local_link.mtu = 1500;
    harness.network.links["zeek-out"] = local_link;

    probe::DispatchConfig config = base_config();
    config.create_veth = false;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kPeerMissing);

    // carrier 起来后不再是 peer_missing（peer 跨 netns 属正常部署）。
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);
}

// §9.1：本端消失后 peer_up_seen / created_by_program 复位，socket 关闭。
void test_peer_up_seen_resets_when_local_disappears() {
    Harness harness;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(base_config());
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(status.peer_up_seen);
    CHECK_TRUE(status.created_by_program);

    harness.network.remove_link("zeek-out");
    dispatch->check_once();
    status = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(status.state == probe::EngineState::kLocalMissing);
    CHECK_FALSE(status.peer_up_seen);
    CHECK_FALSE(status.created_by_program);
}

// 本端删除后以新 ifindex 重建：旧 socket 必须重开，不能继续发旧 ifindex。
void test_socket_reopened_when_ifindex_changes() {
    Harness harness;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(base_config());
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    const std::size_t before = harness.network.opened_sockets();
    CHECK_TRUE(before >= 1);

    // 模拟"本端被删后重建"：ifindex 变化，socket 必须重新打开。
    harness.network.links["zeek-out"].index = 777;
    dispatch->check_once();
    CHECK_TRUE(harness.network.opened_sockets() > before);
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);

    FakeSocket* zeek_socket = harness.network.socket(harness.network.opened_sockets() - 1);
    const std::vector<std::uint8_t> frame = make_frame(64);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket != nullptr && zeek_socket->sent_sizes.size() == 1; }));
    dispatch->stop();
}

// 回归护栏（产品负责要求）：对端绝不能收到 set_mtu / set_up。
void test_peer_never_receives_mtu_or_up() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.resolved_veth_mtu = 9000;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    const char* peer = "zeek-in";
    for (const std::string& call : harness.network.set_mtu_calls) {
        CHECK_TRUE(call.find(peer) == std::string::npos);
    }
    for (const std::string& call : harness.network.set_up_calls) {
        CHECK_TRUE(call.find(peer) == std::string::npos);
    }
    // 对端保持创建后的状态。
    CHECK_FALSE(harness.network.links[peer].admin_up);
    CHECK_EQ(harness.network.links[peer].mtu, static_cast<std::uint32_t>(1500));
}

// 对端 MTU 只读提示：只进 detail，不加 API 字段，且不改动对端。
void test_peer_mtu_hint_goes_to_detail_only() {
    Harness harness;
    harness.network.preinstall_pair("zeek-out", "zeek-in", 9000);
    harness.network.links["zeek-in"].mtu = 1500;  // 引擎侧 MTU 更小
    harness.network.set_carrier("zeek-out", true);
    probe::DispatchConfig config = base_config();
    config.create_veth = false;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();

    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(status.state == probe::EngineState::kAvailable);
    CHECK_TRUE(status.detail.find("MTU") != std::string::npos);
    CHECK_TRUE(status.detail.find("zeek-in") != std::string::npos);
    // 只读：没有对任何一端发起 set_mtu / set_up。
    CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(0));
    CHECK_EQ(harness.network.set_up_calls.size(), static_cast<std::size_t>(0));
}

// A48：kSendFailing 必须有恢复路径（重开 send socket + 清零连续计数）。
void test_send_failing_recovers() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 2;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    FakeSocket* first = harness.network.socket(0);
    if (first == nullptr) {
        dispatch->stop();
        return;
    }
    const std::vector<std::uint8_t> frame = make_frame(96);
    first->scripted.push_back(probe::SendStatus::kLinkError);
    first->scripted.push_back(probe::SendStatus::kLinkError);
    dispatch->submit(view_of(frame));
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([first] { return first->sent_sizes.size() == 2; }));

    // 第一轮：如实报告 kSendFailing（运维可见），此时尚未尝试重开。
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kSendFailing);
    CHECK_FALSE(dispatch->status(probe::Engine::kZeek).available());
    const std::size_t opened_before = harness.network.opened_sockets();

    // 第二轮：重开 socket、清零连续计数 → 回到 kAvailable，且确实换了一个新 socket。
    dispatch->check_once();
    const probe::EngineStatus recovered = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(recovered.state == probe::EngineState::kAvailable);
    CHECK_TRUE(recovered.available());
    CHECK_TRUE(harness.network.opened_sockets() > opened_before);

    // 恢复后能继续发送。
    FakeSocket* latest = harness.network.socket(harness.network.opened_sockets() - 1);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([latest] { return latest != nullptr && latest->sent_sizes.size() >= 1; }));

    // A48：连续失败计数确实被清零——再失败 1 次（阈值 2）不应立刻回到 kSendFailing。
    latest->scripted.push_back(probe::SendStatus::kLinkError);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([latest] { return latest->sent_sizes.size() >= 2; }));
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);
    dispatch->stop();
}

// A42：建链成功但本端配置失败后，后续健康检查要重试本端配置。
void test_config_retry_after_partial_failure() {
    Harness harness;
    harness.network.set_mtu_status = probe::VethOpStatus::kIoError;
    probe::DispatchConfig config = base_config();
    config.resolved_veth_mtu = 9000;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    const std::size_t attempts_before = harness.network.set_mtu_calls.size();
    CHECK_TRUE(attempts_before >= 1);
    // set_mtu 失败即返回，本端不会被置 up。
    CHECK_FALSE(harness.network.links["zeek-out"].admin_up);
    for (const std::string& call : harness.network.set_up_calls) {
        CHECK_TRUE(call.find("zeek-out") == std::string::npos);
    }

    // 故障恢复后，下一次健康检查必须重试并完成配置。
    harness.network.set_mtu_status = probe::VethOpStatus::kOk;
    dispatch->check_once();
    CHECK_TRUE(harness.network.set_mtu_calls.size() > attempts_before);
    CHECK_TRUE(harness.network.links["zeek-out"].admin_up);
    bool configured_up = false;
    for (const std::string& call : harness.network.set_up_calls) {
        if (call == "zeek-out") {
            configured_up = true;
        }
    }
    CHECK_TRUE(configured_up);
}

// A44：发送侧判定顺序——EMSGSIZE 连续阈值优先于 socket 未就绪。
void test_mtu_threshold_precedes_socket_check() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 1;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }
    const std::vector<std::uint8_t> frame = make_frame(9000);
    // 两个阈值都达到：1 次 EMSGSIZE + 1 次其它发送失败。
    zeek_socket->scripted.push_back(probe::SendStatus::kPayloadTooLarge);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 1; }));
    zeek_socket->scripted.push_back(probe::SendStatus::kLinkError);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 2; }));

    // 让 socket 无法重开（ifindex 变化会触发 reset + 重开），此时仍应报 kMtuMismatch。
    harness.network.fail_open_packet_socket = true;
    harness.network.links["zeek-out"].index = 999;
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kMtuMismatch);
    dispatch->stop();
}

// A50：MTU 恢复成功后必须从判定第 1 步重判，不能直接假定可用。

// A56：MTU 恢复的限频（≥5s）与新值必须更大。
void test_mtu_recovery_rate_limit_and_growth() {
    // 1) 新值不大于当前值 → 不写设备，保持 kMtuMismatch。
    {
        Harness harness;
        probe::DispatchConfig config = base_config();
        config.send_error_degrade_threshold = 1;
        config.veth_mtu = 0;
        config.resolved_veth_mtu = 9000;
        config.inherit_mtu_provider = [] { return static_cast<std::uint32_t>(9000); };
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
        if (!dispatch) {
            return;
        }
        CHECK_TRUE(dispatch->start().ok());
        harness.network.set_carrier("zeek-out", true);
        dispatch->check_once();
        FakeSocket* zeek_socket = harness.network.socket(0);
        if (zeek_socket == nullptr) {
            dispatch->stop();
            return;
        }
        zeek_socket->scripted.push_back(probe::SendStatus::kPayloadTooLarge);
        const std::vector<std::uint8_t> frame = make_frame(9000);
        dispatch->submit(view_of(frame));
        CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 1; }));
        harness.network.set_mtu_calls.clear();
        dispatch->check_once();
        CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(0));
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kMtuMismatch);
        dispatch->stop();
    }
    // 2) 限频：刚刚恢复过，再失败一次时不得立刻改写 MTU；5 秒后才允许再升。
    {
        Harness harness;
        probe::DispatchConfig config = base_config();
        config.send_error_degrade_threshold = 1;
        config.veth_mtu = 0;
        config.resolved_veth_mtu = 1500;
        std::uint32_t sampled = 9000;
        config.inherit_mtu_provider = [&sampled] { return sampled; };
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
        if (!dispatch) {
            return;
        }
        CHECK_TRUE(dispatch->start().ok());
        harness.network.set_carrier("zeek-out", true);
        dispatch->check_once();
        FakeSocket* zeek_socket = harness.network.socket(0);
        if (zeek_socket == nullptr) {
            dispatch->stop();
            return;
        }
        const std::vector<std::uint8_t> frame = make_frame(9000);
        zeek_socket->scripted.push_back(probe::SendStatus::kPayloadTooLarge);
        dispatch->submit(view_of(frame));
        CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 1; }));
        dispatch->check_once();  // 第一次恢复：1500 → 9000
        CHECK_EQ(dispatch->status(probe::Engine::kZeek).effective_mtu,
                 static_cast<std::uint32_t>(9000));

        // 再次超限，但刚恢复过 → 5 秒内不得写设备。
        zeek_socket->scripted.push_back(probe::SendStatus::kPayloadTooLarge);
        const bool second_sent = [&] {
            dispatch->submit(view_of(frame));
            return wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 2; });
        }();
        if (!second_sent) {
            const probe::StatsSnapshot debug = harness.stats->snapshot();
            std::printf("[dispatch] diag: any_available=%d sent=%zu accepted=%llu all_down=%llu "
                        "queue_drops=%llu sockets=%zu state=%s\n",
                        dispatch->any_available() ? 1 : 0, zeek_socket->sent_sizes.size(),
                        static_cast<unsigned long long>(debug.accepted.packets),
                        static_cast<unsigned long long>(debug.all_down_drops.packets),
                        static_cast<unsigned long long>(debug.queue_drops.packets),
                        harness.network.opened_sockets(),
                        probe::engine_state_name(dispatch->status(probe::Engine::kZeek).state));
        }
        CHECK_TRUE(second_sent);
        harness.network.set_mtu_calls.clear();
        sampled = 16000;
        dispatch->check_once();
        CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(0));
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kMtuMismatch);

        // 超过 5 秒后允许再次升（16000 > 9000）。
        std::this_thread::sleep_for(std::chrono::milliseconds(5200));
        dispatch->check_once();
        CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(1));
        CHECK_EQ(dispatch->status(probe::Engine::kZeek).effective_mtu,
                 static_cast<std::uint32_t>(16000));
        dispatch->stop();
    }
}

// A42：create 成功、set_up 失败 → 不重建，下一次检查只重试配置，故障清除后本端最终 up。
void test_set_up_failure_retries_without_rebuilding() {
    Harness harness;
    harness.network.set_up_status = probe::VethOpStatus::kIoError;
    probe::DispatchConfig config = base_config();
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    dispatch->check_once();
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(1));  // 唯一一路建一次
    const std::size_t up_calls_before = harness.network.set_up_calls.size();
    CHECK_TRUE(up_calls_before >= 1);  // 确实尝试过 set_up 并失败
    CHECK_FALSE(harness.network.links["zeek-out"].admin_up);

    // 故障清除后：只重试本端配置，绝不能再次 create（否则会撞名/重建链路）。
    harness.network.set_up_status = probe::VethOpStatus::kOk;
    dispatch->check_once();
    CHECK_EQ(harness.network.create_calls.size(), static_cast<std::size_t>(1));
    CHECK_TRUE(harness.network.set_up_calls.size() > up_calls_before);
    CHECK_TRUE(harness.network.links["zeek-out"].admin_up);
}

// A48：用行为证明恢复函数确实把连续计数清零（不是靠恢复后的成功发送顺带清零）。
void test_recovery_starts_counting_from_zero() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 2;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }
    const std::vector<std::uint8_t> frame = make_frame(96);
    zeek_socket->scripted.push_back(probe::SendStatus::kLinkError);
    zeek_socket->scripted.push_back(probe::SendStatus::kLinkError);
    dispatch->submit(view_of(frame));
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 2; }));

    dispatch->check_once();  // 第一轮：如实报 kSendFailing
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kSendFailing);
    dispatch->check_once();  // 第二轮：恢复（重开 socket + 计数清零）
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);

    FakeSocket* latest = harness.network.socket(harness.network.opened_sockets() - 1);
    if (latest == nullptr) {
        dispatch->stop();
        return;
    }
    // 恢复后再失败 1 次：必须仍可用（计数从 0 起算，1 < 阈值 2）。
    latest->scripted.push_back(probe::SendStatus::kLinkError);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([latest] { return latest->sent_sizes.size() >= 1; }));
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);

    // 第 2 次失败才降级。
    latest->scripted.push_back(probe::SendStatus::kLinkError);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([latest] { return latest->sent_sizes.size() >= 2; }));
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kSendFailing);
    dispatch->stop();
}

// A50：MTU 恢复路径同样要"恢复后重读事实重判"，不能直接假定 kAvailable。
void test_mtu_recovery_rejudges_state() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 1;
    config.veth_mtu = 0;              // 继承模式，允许运行期恢复
    config.resolved_veth_mtu = 1500;
    config.inherit_mtu_provider = [] { return static_cast<std::uint32_t>(9000); };
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();

    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }
    zeek_socket->scripted.push_back(probe::SendStatus::kPayloadTooLarge);
    const std::vector<std::uint8_t> frame = make_frame(9000);
    dispatch->submit(view_of(frame));
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 1; }));

    // MTU 恢复（set_mtu）过程中链路掉 carrier：本轮重判必须看到，不能直接报可用。
    harness.network.on_set_mtu = [&harness] {
        harness.network.set_carrier("zeek-out", false);
    };
    harness.network.set_mtu_calls.clear();
    dispatch->check_once();
    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(1));  // 恢复确实执行
    CHECK_EQ(status.effective_mtu, static_cast<std::uint32_t>(9000));
    CHECK_TRUE(status.state == probe::EngineState::kPeerDown);  // 重判看到 carrier=0
    dispatch->stop();
}

// 需求基线 §9.3：状态枚举不变，detail 必须能区分三种情况，不许一律写 carrier is down。
void test_detail_wording_distinguishes_three_cases() {
    // 1) 本次建链、对端从未 up → kPeerWaitUp（等待，不是"断过"）
    {
        Harness harness;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(base_config());
        if (!dispatch) {
            return;
        }
        dispatch->check_once();
        const probe::EngineStatus waiting = dispatch->status(probe::Engine::kZeek);
        CHECK_TRUE(waiting.state == probe::EngineState::kPeerWaitUp);
        CHECK_TRUE(waiting.created_by_program);
        CHECK_FALSE(waiting.peer_up_seen);
        CHECK_TRUE(waiting.detail.find("waiting for peer") != std::string::npos);
        CHECK_TRUE(waiting.detail.find("had been up") == std::string::npos);
        CHECK_TRUE(waiting.detail.find("unknown") == std::string::npos);
    }
    // 2) 复用已有链路、本进程从未见过 up → kPeerDown，但文案说明"无法判断"
    {
        Harness harness;
        harness.network.preinstall_pair("zeek-out", "zeek-in", 1500);
        probe::DispatchConfig config = base_config();
        config.create_veth = false;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
        if (!dispatch) {
            return;
        }
        dispatch->check_once();
        const probe::EngineStatus reused = dispatch->status(probe::Engine::kZeek);
        CHECK_TRUE(reused.state == probe::EngineState::kPeerDown);
        CHECK_FALSE(reused.created_by_program);
        CHECK_FALSE(reused.peer_up_seen);
        CHECK_TRUE(reused.detail.find("unknown whether the peer was ever up") != std::string::npos);
        CHECK_TRUE(reused.detail.find("had been up in this process") == std::string::npos);
    }
    // 3) 本进程内曾经 up 过、随后 carrier 掉了 → kPeerDown，文案写明"曾经通过"
    {
        Harness harness;
        probe::DispatchConfig config = base_config();
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
        if (!dispatch) {
            return;
        }
        dispatch->check_once();
        harness.network.set_carrier("zeek-out", true);
        dispatch->check_once();
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);
        harness.network.set_carrier("zeek-out", false);
        dispatch->check_once();
        const probe::EngineStatus dropped = dispatch->status(probe::Engine::kZeek);
        CHECK_TRUE(dropped.state == probe::EngineState::kPeerDown);
        CHECK_TRUE(dropped.peer_up_seen);
        CHECK_TRUE(dropped.detail.find("had been up in this process") != std::string::npos);
        CHECK_TRUE(dropped.detail.find("unknown") == std::string::npos);
    }
}

// §9.2 窗口口径：成功与失败交替（连续计数永不触发）时，必须靠占比判定进 kMtuMismatch。
void test_mtu_window_detects_interleaved_loss() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 100;  // 关掉连续快速路径，只验窗口
    config.queue_capacity = 4096;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }
    constexpr std::size_t kTotal = 1000;
    for (std::size_t index = 0; index < kTotal; ++index) {
        // 每 5 个里 1 个 EMSGSIZE = 20% 失败率，且永远不连续。
        zeek_socket->scripted.push_back(index % 5 == 4 ? probe::SendStatus::kPayloadTooLarge
                                               : probe::SendStatus::kOk);
    }
    const std::vector<std::uint8_t> frame = make_frame(1200);
    for (std::size_t index = 0; index < kTotal; ++index) {
        dispatch->submit(view_of(frame));
    }
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() >= kTotal; }));

    dispatch->check_once();
    const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
    CHECK_TRUE(status.state == probe::EngineState::kMtuMismatch);
    CHECK_TRUE(status.detail.find("EMSGSIZE") != std::string::npos);
    CHECK_TRUE(status.detail.find("%") != std::string::npos);
    CHECK_TRUE(status.detail.find("in last") != std::string::npos);
    // 需求补充（含 owner 对 item 262 的裁定）：detail 要指向 offload 诱因，但表述必须是
    // "程序已自行关闭 offload，仍有 EMSGSIZE 就是别的原因"，不能引导运维手工 ethtool。
    CHECK_TRUE(status.detail.find("disables GRO/LRO") != std::string::npos);
    CHECK_TRUE(status.detail.find("peer veth MTU") != std::string::npos);
    CHECK_TRUE(status.detail.find("ethtool") == std::string::npos);
    dispatch->stop();
}

// 反例：失败率 0.1% 远低于阈值，不得误判（否则从"从不报警"变成"天天误报"）。
void test_mtu_window_ignores_low_loss_rate() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 100;
    config.queue_capacity = 4096;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }
    constexpr std::size_t kTotal = 1000;
    for (std::size_t index = 0; index < kTotal; ++index) {
        zeek_socket->scripted.push_back(index == kTotal / 2 ? probe::SendStatus::kPayloadTooLarge
                                                    : probe::SendStatus::kOk);
    }
    const std::vector<std::uint8_t> frame = make_frame(1200);
    for (std::size_t index = 0; index < kTotal; ++index) {
        dispatch->submit(view_of(frame));
    }
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() >= kTotal; }));

    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);
    dispatch->stop();
}

// 恢复后窗口清空：新样本不足下限时不得立刻再判（§8 只升本端 MTU）。
void test_mtu_window_resets_after_recovery() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 100;
    config.queue_capacity = 4096;
    config.veth_mtu = 0;
    config.resolved_veth_mtu = 1500;
    config.inherit_mtu_provider = [] { return static_cast<std::uint32_t>(9000); };
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }
    constexpr std::size_t kTotal = 1000;
    for (std::size_t index = 0; index < kTotal; ++index) {
        zeek_socket->scripted.push_back(index % 5 == 4 ? probe::SendStatus::kPayloadTooLarge
                                               : probe::SendStatus::kOk);
    }
    const std::vector<std::uint8_t> frame = make_frame(1200);
    for (std::size_t index = 0; index < kTotal; ++index) {
        dispatch->submit(view_of(frame));
    }
    CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() >= kTotal; }));

    // 触发窗口判定并恢复成功（MTU 升到 9000，窗口清空）。
    harness.network.set_mtu_calls.clear();
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);
    CHECK_EQ(harness.network.set_mtu_calls.size(), static_cast<std::size_t>(1));
    CHECK_EQ(dispatch->status(probe::Engine::kZeek).effective_mtu,
             static_cast<std::uint32_t>(9000));

    // 恢复后只来 20 个样本（含 4 个失败，比例 20%）：样本数不足下限，不得再判。
    const std::size_t before = zeek_socket->sent_sizes.size();
    for (std::size_t index = 0; index < 20; ++index) {
        zeek_socket->scripted.push_back(index % 5 == 4 ? probe::SendStatus::kPayloadTooLarge
                                               : probe::SendStatus::kOk);
    }
    for (std::size_t index = 0; index < 20; ++index) {
        dispatch->submit(view_of(frame));
    }
    CHECK_TRUE(wait_until([zeek_socket, before] { return zeek_socket->sent_sizes.size() >= before + 20; }));
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);
    dispatch->stop();
}

// ---- item 291：窗口阈值下限 + burst 读取侧过期 ----

// 1) 阈值下限：100 样本 + 1 次失败不得判定（旧实现会误判），3 次才算。
void test_mtu_window_requires_min_errors() {
    struct Case {
        std::size_t samples;
        std::size_t failures;
        bool expect_alert;
    };
    const Case cases[] = {{99, 1, false}, {100, 1, false}, {100, 3, true}};
    for (const Case& item : cases) {
        Harness harness;
        probe::DispatchConfig config = base_config();
        config.send_error_degrade_threshold = 100;  // 关掉连续快速路径
        config.queue_capacity = 4096;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
        if (!dispatch) {
            return;
        }
        CHECK_TRUE(dispatch->start().ok());
        harness.network.set_carrier("zeek-out", true);
        dispatch->check_once();
        FakeSocket* zeek_socket = harness.network.socket(0);
        if (zeek_socket == nullptr) {
            dispatch->stop();
            return;
        }
        const std::vector<std::uint8_t> frame = make_frame(1200);
        std::size_t target = zeek_socket->sent_sizes.size() + item.samples;
        for (std::size_t index = 0; index < item.samples; ++index) {
            zeek_socket->scripted.push_back(index < item.failures ? probe::SendStatus::kPayloadTooLarge
                                                          : probe::SendStatus::kOk);
        }
        for (std::size_t index = 0; index < item.samples; ++index) {
            dispatch->submit(view_of(frame));
        }
        wait_until([zeek_socket, target] { return zeek_socket->sent_sizes.size() >= target; });
        dispatch->check_once();
        const bool alert = dispatch->status(probe::Engine::kZeek).state ==
                           probe::EngineState::kMtuMismatch;
        if (alert != item.expect_alert) {
            std::printf("[dispatch] diag limit: samples=%zu failures=%zu alert=%d\n",
                        item.samples, item.failures, alert ? 1 : 0);
            report_failure(__FILE__, __LINE__, "mtu window lower bound mismatch");
        }
        dispatch->stop();
    }
}

// 2) 占比边界：999+9（0.9%）不判，1000+10（1.0%）判。
void test_mtu_window_ratio_boundary() {
    struct Case {
        std::size_t samples;
        std::size_t failures;
        bool expect_alert;
    };
    const Case cases[] = {{999, 9, false}, {1000, 10, true}};
    for (const Case& item : cases) {
        Harness harness;
        probe::DispatchConfig config = base_config();
        config.send_error_degrade_threshold = 100;
        config.queue_capacity = 4096;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
        if (!dispatch) {
            return;
        }
        CHECK_TRUE(dispatch->start().ok());
        harness.network.set_carrier("zeek-out", true);
        dispatch->check_once();
        FakeSocket* zeek_socket = harness.network.socket(0);
        if (zeek_socket == nullptr) {
            dispatch->stop();
            return;
        }
        const std::vector<std::uint8_t> frame = make_frame(1200);
        const std::size_t target = zeek_socket->sent_sizes.size() + item.samples;
        for (std::size_t index = 0; index < item.samples; ++index) {
            zeek_socket->scripted.push_back(index < item.failures ? probe::SendStatus::kPayloadTooLarge
                                                          : probe::SendStatus::kOk);
        }
        for (std::size_t index = 0; index < item.samples; ++index) {
            dispatch->submit(view_of(frame));
        }
        wait_until([zeek_socket, target] { return zeek_socket->sent_sizes.size() >= target; });
        dispatch->check_once();
        const bool alert = dispatch->status(probe::Engine::kZeek).state ==
                           probe::EngineState::kMtuMismatch;
        if (alert != item.expect_alert) {
            std::printf("[dispatch] diag ratio: samples=%zu failures=%zu alert=%d\n",
                        item.samples, item.failures, alert ? 1 : 0);
            report_failure(__FILE__, __LINE__, "mtu window ratio boundary mismatch");
        }
        dispatch->stop();
    }
}

// 3) 淘汰正确性：窗口满后新样本挤掉最老样本，判据随之翻转。
//    注意：判定一旦成立，dispatch 会停止向该路发送（available=false），
//    所以淘汰只能在"尚未 check_once"期间连续发送来验证。
void test_mtu_window_evicts_old_samples() {
    struct Case {
        std::size_t failures;
        std::size_t successes_after;
        bool expect_alert;
        const char* what;
    };
    // 10 次失败 + 1990 次成功：失败样本被完全挤出 → 不判；
    // 10 次失败 + 990 次成功：窗口仍保留那 10 次失败 → 判。
    const Case cases[] = {{10, 1990, false, "evicted"}, {10, 990, true, "still in window"}};
    for (const Case& item : cases) {
        Harness harness;
        probe::DispatchConfig config = base_config();
        config.send_error_degrade_threshold = 100;  // 关掉连续快速路径
        config.queue_capacity = 8192;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
        if (!dispatch) {
            return;
        }
        CHECK_TRUE(dispatch->start().ok());
        harness.network.set_carrier("zeek-out", true);
        dispatch->check_once();
        FakeSocket* zeek_socket = harness.network.socket(0);
        if (zeek_socket == nullptr) {
            dispatch->stop();
            return;
        }
        const std::vector<std::uint8_t> frame = make_frame(1200);
        const std::size_t total = item.failures + item.successes_after;
        const std::size_t target = zeek_socket->sent_sizes.size() + total;
        for (std::size_t index = 0; index < total; ++index) {
            zeek_socket->scripted.push_back(index < item.failures ? probe::SendStatus::kPayloadTooLarge
                                                          : probe::SendStatus::kOk);
        }
        for (std::size_t index = 0; index < total; ++index) {
            dispatch->submit(view_of(frame));
        }
        const bool sent = wait_until([zeek_socket, target] { return zeek_socket->sent_sizes.size() >= target; });
        if (!sent) {
            std::printf("[dispatch] diag evict: sent=%zu target=%zu map=%s\\n",
                        zeek_socket->sent_sizes.size(), target, item.what);
            report_failure(__FILE__, __LINE__, "eviction case did not send all frames");
            dispatch->stop();
            continue;
        }
        dispatch->check_once();
        const bool alert =
            dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kMtuMismatch;
        if (alert != item.expect_alert) {
            std::printf("[dispatch] diag evict: map=%s failures=%zu after=%zu alert=%d\\n",
                        item.what, item.failures, item.successes_after, alert ? 1 : 0);
            report_failure(__FILE__, __LINE__, "mtu window eviction verdict mismatch");
        }
        dispatch->stop();
    }
}

// 4) burst 按读取时刻过期：静默 10.5s / 30s 后，"last 10s" 计数必须归零。
void test_mtu_window_burst_expires_on_read() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 100;
    config.queue_capacity = 4096;
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    std::int64_t fake_now = 1000;
    probe::dispatch_testing::set_monotonic_clock([&fake_now] { return fake_now; });
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        probe::dispatch_testing::set_monotonic_clock({});
        dispatch->stop();
        return;
    }
    const std::vector<std::uint8_t> frame = make_frame(1200);
    // 200 次发送、半数为 EMSGSIZE，全部落在同一个"秒"里 → burst 计数 100。
    std::size_t target = zeek_socket->sent_sizes.size() + 200;
    for (std::size_t index = 0; index < 200; ++index) {
        zeek_socket->scripted.push_back(index % 2 == 0 ? probe::SendStatus::kPayloadTooLarge
                                               : probe::SendStatus::kOk);
    }
    for (std::size_t index = 0; index < 200; ++index) {
        dispatch->submit(view_of(frame));
    }
    wait_until([zeek_socket, target] { return zeek_socket->sent_sizes.size() >= target; });
    dispatch->check_once();
    const std::string before = dispatch->status(probe::Engine::kZeek).detail;
    CHECK_TRUE(before.find("100 in last 10s") != std::string::npos);

    // 9.5 秒后仍在窗口内
    fake_now += 9500;
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).detail.find("100 in last 10s") !=
               std::string::npos);

    // 10.5 秒后：没有新发送，burst 必须失效，不得再写"last 10s 里 100 次"
    fake_now += 1000;
    dispatch->check_once();
    const std::string expired = dispatch->status(probe::Engine::kZeek).detail;
    CHECK_TRUE(expired.find(", 0 in last 10s") != std::string::npos);
    CHECK_TRUE(expired.find("100 in last 10s") == std::string::npos);

    // 再静默 30 秒仍然是 0
    fake_now += 30000;
    dispatch->check_once();
    CHECK_TRUE(dispatch->status(probe::Engine::kZeek).detail.find(", 0 in last 10s") !=
               std::string::npos);
    probe::dispatch_testing::set_monotonic_clock({});
    dispatch->stop();
}

// 5) 并发安全性：worker 持续发送（写窗口）与 health 线程读到同一结构。
void test_mtu_window_concurrent_read_write() {
    Harness harness;
    probe::DispatchConfig config = base_config();
    config.send_error_degrade_threshold = 100;
    config.queue_capacity = 4096;
    config.health_interval_ms = 5;  // 让 health 线程真的并发读
    std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
    if (!dispatch) {
        return;
    }
    CHECK_TRUE(dispatch->start().ok());
    harness.network.set_carrier("zeek-out", true);
    dispatch->check_once();
    FakeSocket* zeek_socket = harness.network.socket(0);
    if (zeek_socket == nullptr) {
        dispatch->stop();
        return;
    }
    const std::vector<std::uint8_t> frame = make_frame(1200);
    constexpr std::size_t kTotal = 800;
    std::size_t target = zeek_socket->sent_sizes.size() + kTotal;
    // 失败率 0.5%（低于 1% 阈值且失败次数 4 < 3? 不，4 >= 3 但比例不足）→ 保证全程 available，
    // 否则一旦判定 kMtuMismatch，worker 会停止发送，后面的断言就失去意义。
    for (std::size_t index = 0; index < kTotal; ++index) {
        zeek_socket->scripted.push_back(index % 200 == 0 ? probe::SendStatus::kPayloadTooLarge
                                                 : probe::SendStatus::kOk);
    }
    for (std::size_t index = 0; index < kTotal; ++index) {
        dispatch->submit(view_of(frame));
    }
    // 同时在前台反复读状态（health 线程也在读）
    std::size_t reads = 0;
    bool valid_states = true;
    // 硬上限 5 秒：卡住就带着诊断失败，绝不让 ctest 被 20 分钟 job timeout 拖死。
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (zeek_socket->sent_sizes.size() < target &&
           std::chrono::steady_clock::now() < deadline) {
        const probe::EngineStatus status = dispatch->status(probe::Engine::kZeek);
        valid_states = valid_states &&
                       (status.state == probe::EngineState::kAvailable ||
                        status.state == probe::EngineState::kMtuMismatch ||
                        status.state == probe::EngineState::kSendFailing);
        ++reads;
    }
    const bool finished = zeek_socket->sent_sizes.size() >= target;
    if (!finished || !valid_states) {
        std::printf("[dispatch] diag concurrent: sent=%zu/%zu reads=%zu valid_states=%d "
                    "state=%s\\n",
                    zeek_socket->sent_sizes.size(), target, reads, valid_states ? 1 : 0,
                    probe::engine_state_name(dispatch->status(probe::Engine::kZeek).state));
    }
    CHECK_TRUE(valid_states);
    CHECK_TRUE(finished);  // 5 秒内必须完成
    const std::size_t zeek_index = probe::engine_index(probe::Engine::kZeek);
    // 等 stats 追上（send() 的记录早于 on_sent），然后再做精确断言。
    const auto attempts_of = [zeek_index](const probe::StatsSnapshot& snapshot) {
        return snapshot.engines[zeek_index].sent.packets +
               snapshot.engines[zeek_index].mtu_errors.packets;
    };
    const bool stats_settled = wait_for_stats(harness, [&attempts_of, kTotal](
                                                      const probe::StatsSnapshot& snapshot) {
        return attempts_of(snapshot) >= kTotal;
    });
    const probe::StatsSnapshot snapshot = harness.stats->snapshot();
    if (!stats_settled || attempts_of(snapshot) != kTotal ||
        snapshot.engines[zeek_index].unavailable_drops.packets != 0) {
        std::printf("[dispatch] diag concurrent stats: attempts=%llu sent=%llu mtu_errors=%llu "
                    "unavailable=%llu queue_drops=%llu settled=%d\n",
                    static_cast<unsigned long long>(attempts_of(snapshot)),
                    static_cast<unsigned long long>(snapshot.engines[zeek_index].sent.packets),
                    static_cast<unsigned long long>(snapshot.engines[zeek_index].mtu_errors.packets),
                    static_cast<unsigned long long>(
                        snapshot.engines[zeek_index].unavailable_drops.packets),
                    static_cast<unsigned long long>(snapshot.queue_drops.packets),
                    stats_settled ? 1 : 0);
    }
    CHECK_TRUE(stats_settled);
    // 每个发送尝试都必须有归属：kOk 进 sent、EMSGSIZE 进 mtu_errors；总和必须精确等于 kTotal。
    CHECK_EQ(attempts_of(snapshot), static_cast<std::uint64_t>(kTotal));
    // 全程应保持 available：任何 unavailable_drops / queue_drops 都说明中途被判为不可用或队列溢出。
    CHECK_EQ(snapshot.engines[zeek_index].unavailable_drops.packets,
             static_cast<std::uint64_t>(0));
    CHECK_EQ(snapshot.queue_drops.packets, static_cast<std::uint64_t>(0));
    dispatch->stop();
}

// item 305：stop() 必须每次都能在有界时间内返回（历史上这里是 20 分钟挂死点）。
// 用测试里最坏的配置（health_interval_ms = 1 小时）复现当初的丢失唤醒场景，连做 20 轮。
void test_stop_is_bounded_and_repeatable() {
    constexpr int kRounds = 20;
    constexpr auto kDeadline = std::chrono::milliseconds(2000);
    for (int round = 0; round < kRounds; ++round) {
        Harness harness;
        probe::DispatchConfig config = base_config();  // health_interval_ms = 3600000
        config.queue_capacity = 64;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make(config);
        if (!dispatch) {
            return;
        }
        CHECK_TRUE(dispatch->start().ok());
        harness.network.set_carrier("zeek-out", true);
        dispatch->check_once();
        dispatch->submit(view_of(make_frame(64)));
        const auto begin = std::chrono::steady_clock::now();
        dispatch->stop();
        const auto elapsed = std::chrono::steady_clock::now() - begin;
        if (elapsed > kDeadline) {
            std::printf("[dispatch] diag stop: round=%d elapsed_ms=%lld\n", round,
                        static_cast<long long>(
                            std::chrono::duration_cast<std::chrono::milliseconds>(elapsed)
                                .count()));
            report_failure(__FILE__, __LINE__, "stop() exceeded its deadline");
        }
        // 幂等：再停一次也不许卡。
        dispatch->stop();
    }
}

// item 338：进入 kSendFailing 的三条分支必须各打一条 error 级日志，并限频。
void test_send_failing_logs_with_rate_limit() {
    // 分支 1：打不开 send socket
    {
        Harness harness;
        harness.network.fail_open_packet_socket = true;
        probe::DispatchConfig config = base_config();
        config.send_error_degrade_threshold = 2;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make_logged(config);
        if (!dispatch) {
            return;
        }
        CHECK_TRUE(dispatch->start().ok());
        harness.network.set_carrier("zeek-out", true);
        dispatch->check_once();
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kSendFailing);
        const std::string needle = "entered send_failing: cannot open send socket";
        CHECK_EQ(harness.capture.count(probe::LogLevel::kError, needle),
                 static_cast<std::size_t>(1));
        CHECK_TRUE(harness.capture.count(probe::LogLevel::kError, "engine zeek") >= 1);
        CHECK_TRUE(harness.capture.count(probe::LogLevel::kError, "veth zeek-out") >= 1);
        // 限频：状态照常每轮成立，但日志不刷屏。
        dispatch->check_once();
        dispatch->check_once();
        dispatch->check_once();
        CHECK_EQ(harness.capture.count(probe::LogLevel::kError, needle),
                 static_cast<std::size_t>(1));
        dispatch->stop();
    }
    // 分支 2：连续失败达阈值（首次） → 下一轮恢复成功，两条日志可配对
    {
        Harness harness;
        probe::DispatchConfig config = base_config();
        config.send_error_degrade_threshold = 2;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make_logged(config);
        if (!dispatch) {
            return;
        }
        CHECK_TRUE(dispatch->start().ok());
        harness.network.set_carrier("zeek-out", true);
        dispatch->check_once();
        FakeSocket* zeek_socket = harness.network.socket(0);
        if (zeek_socket == nullptr) {
            dispatch->stop();
            return;
        }
        const std::vector<std::uint8_t> frame = make_frame(96);
        zeek_socket->scripted.push_back(probe::SendStatus::kLinkError);
        zeek_socket->scripted.push_back(probe::SendStatus::kLinkError);
        dispatch->submit(view_of(frame));
        dispatch->submit(view_of(frame));
        CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 2; }));

        dispatch->check_once();
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kSendFailing);
        const std::string needle =
            "entered send_failing: consecutive send failures reached threshold";
        CHECK_EQ(harness.capture.count(probe::LogLevel::kError, needle),
                 static_cast<std::size_t>(1));
        CHECK_TRUE(harness.capture.count(probe::LogLevel::kError, "consecutive_send_errors=2") >= 1);

        dispatch->check_once();  // 恢复成功
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kAvailable);
        CHECK_TRUE(harness.capture.count_any_level("send side recovered on zeek-out") >= 1);
        dispatch->stop();
    }
    // 分支 3：重开 socket 失败
    {
        Harness harness;
        probe::DispatchConfig config = base_config();
        config.send_error_degrade_threshold = 2;
        std::unique_ptr<probe::IDispatch> dispatch = harness.make_logged(config);
        if (!dispatch) {
            return;
        }
        CHECK_TRUE(dispatch->start().ok());
        harness.network.set_carrier("zeek-out", true);
        dispatch->check_once();
        FakeSocket* zeek_socket = harness.network.socket(0);
        if (zeek_socket == nullptr) {
            dispatch->stop();
            return;
        }
        const std::vector<std::uint8_t> frame = make_frame(96);
        zeek_socket->scripted.push_back(probe::SendStatus::kLinkError);
        zeek_socket->scripted.push_back(probe::SendStatus::kLinkError);
        dispatch->submit(view_of(frame));
        dispatch->submit(view_of(frame));
        CHECK_TRUE(wait_until([zeek_socket] { return zeek_socket->sent_sizes.size() == 2; }));
        dispatch->check_once();  // 首次：分支 2 日志，置"待重试"标记
        // 让重开必然失败，再判一轮 → 分支 3
        harness.network.fail_open_packet_socket = true;
        dispatch->check_once();
        CHECK_TRUE(dispatch->status(probe::Engine::kZeek).state == probe::EngineState::kSendFailing);
        const std::string needle = "entered send_failing: send socket reopen failed";
        CHECK_EQ(harness.capture.count(probe::LogLevel::kError, needle),
                 static_cast<std::size_t>(1));
        dispatch->check_once();
        CHECK_EQ(harness.capture.count(probe::LogLevel::kError, needle),
                 static_cast<std::size_t>(1));  // 限频
        dispatch->stop();
    }
}

}  // namespace

// 全局看门狗：任何用例若把进程挂住，宁可 2 分钟内失败并指名用例，
// 也不要让 ctest/CI job 吃满 20 分钟超时（item 305）。
namespace {
std::atomic<const char*> g_current_case{nullptr};
std::atomic<bool> g_suite_finished{false};
}  // namespace

void run_case(const char* name, void (*function)()) {
    g_current_case.store(name);
    std::printf("[dispatch] running %s\n", name);
    std::fflush(stdout);
    function();
    std::printf("[dispatch] done %s\n", name);
    std::fflush(stdout);
}

int main() {
    std::thread watchdog([] {
        for (int tick = 0; tick < 240; ++tick) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            if (g_suite_finished.load()) {
                return;
            }
        }
        const char* stuck = g_current_case.load();
        std::printf("[dispatch] WATCHDOG: suite exceeded 120s, stuck after %s\n",
                    stuck == nullptr ? "(startup)" : stuck);
        std::fflush(stdout);
        std::_Exit(4);
    });
    watchdog.detach();
    // 用例卡住时能在 CI 日志里看到最后一条，stdout 不做全缓冲。
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    run_case("test_ensure_creates_pair_and_configures_local_only", &test_ensure_creates_pair_and_configures_local_only);
    run_case("test_carrier_up_becomes_available", &test_carrier_up_becomes_available);
    run_case("test_reused_pair_is_not_touched", &test_reused_pair_is_not_touched);
    run_case("test_peer_conflict_detected", &test_peer_conflict_detected);
    run_case("test_create_disabled_reports_local_missing", &test_create_disabled_reports_local_missing);
    run_case("test_peer_name_taken_blocks_creation", &test_peer_name_taken_blocks_creation);
    run_case("test_admin_down_and_carrier_loss", &test_admin_down_and_carrier_loss);
    run_case("test_create_failure_degrades_engine", &test_create_failure_degrades_engine);
    run_case("test_netns_creates_peer_inside_and_configures_both",
             &test_netns_creates_peer_inside_and_configures_both);
    run_case("test_netns_target_unavailable_retries", &test_netns_target_unavailable_retries);
    run_case("test_netns_carrier_down_is_not_peer_missing",
             &test_netns_carrier_down_is_not_peer_missing);
    run_case("test_netns_recreates_pair_after_netns_death",
             &test_netns_recreates_pair_after_netns_death);
    run_case("test_netns_peer_config_retries_without_rebuilding",
             &test_netns_peer_config_retries_without_rebuilding);
    run_case("test_netns_mtu_recovery_raises_both_ends",
             &test_netns_mtu_recovery_raises_both_ends);
    run_case("test_send_paths_and_counters", &test_send_paths_and_counters);
    run_case("test_link_errors_reach_send_failing", &test_link_errors_reach_send_failing);
    run_case("test_unavailable_engine_drops_as_all_down", &test_unavailable_engine_drops_as_all_down);
    run_case("test_all_down_and_queue_limits", &test_all_down_and_queue_limits);
    run_case("test_mtu_recovery_grows_local_only", &test_mtu_recovery_grows_local_only);
    run_case("test_explicit_mtu_disables_recovery", &test_explicit_mtu_disables_recovery);
    run_case("test_invalid_config_rejected", &test_invalid_config_rejected);
    run_case("test_veth_status_is_structured", &test_veth_status_is_structured);
    run_case("test_single_end_present_is_not_rebuilt", &test_single_end_present_is_not_rebuilt);
    run_case("test_unresolvable_peer_down_is_peer_missing", &test_unresolvable_peer_down_is_peer_missing);
    run_case("test_peer_up_seen_resets_when_local_disappears", &test_peer_up_seen_resets_when_local_disappears);
    run_case("test_socket_reopened_when_ifindex_changes", &test_socket_reopened_when_ifindex_changes);
    run_case("test_peer_never_receives_mtu_or_up", &test_peer_never_receives_mtu_or_up);
    run_case("test_peer_mtu_hint_goes_to_detail_only", &test_peer_mtu_hint_goes_to_detail_only);
    run_case("test_send_failing_recovers", &test_send_failing_recovers);
    run_case("test_config_retry_after_partial_failure", &test_config_retry_after_partial_failure);
    run_case("test_mtu_threshold_precedes_socket_check", &test_mtu_threshold_precedes_socket_check);
    run_case("test_set_up_failure_retries_without_rebuilding",
             &test_set_up_failure_retries_without_rebuilding);
    run_case("test_recovery_starts_counting_from_zero", &test_recovery_starts_counting_from_zero);
    run_case("test_mtu_recovery_rejudges_state", &test_mtu_recovery_rejudges_state);
    run_case("test_mtu_recovery_rate_limit_and_growth", &test_mtu_recovery_rate_limit_and_growth);
    run_case("test_detail_wording_distinguishes_three_cases",
             &test_detail_wording_distinguishes_three_cases);
    run_case("test_mtu_window_requires_min_errors", &test_mtu_window_requires_min_errors);
    run_case("test_mtu_window_ratio_boundary", &test_mtu_window_ratio_boundary);
    run_case("test_mtu_window_evicts_old_samples", &test_mtu_window_evicts_old_samples);
    run_case("test_mtu_window_burst_expires_on_read", &test_mtu_window_burst_expires_on_read);
    run_case("test_mtu_window_concurrent_read_write", &test_mtu_window_concurrent_read_write);
    run_case("test_stop_is_bounded_and_repeatable", &test_stop_is_bounded_and_repeatable);
    run_case("test_send_failing_logs_with_rate_limit", &test_send_failing_logs_with_rate_limit);
    run_case("test_mtu_window_detects_interleaved_loss", &test_mtu_window_detects_interleaved_loss);
    run_case("test_mtu_window_ignores_low_loss_rate", &test_mtu_window_ignores_low_loss_rate);
    run_case("test_mtu_window_resets_after_recovery", &test_mtu_window_resets_after_recovery);

    g_suite_finished.store(true);
    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("dispatch: all checks passed\n");
    return 0;
}
