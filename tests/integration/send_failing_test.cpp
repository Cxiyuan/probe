// #323 接缝级证据：在 IPacketSocket 边界注入发送失败，跑真实 IDispatch 状态机。
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "probe/dispatch.hpp"
#include "probe/network.hpp"
#include "probe/stats.hpp"

namespace {

int g_failures = 0;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition)) {                                                    \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__,        \
                         __LINE__, #condition);                                \
            ++g_failures;                                                      \
        }                                                                      \
    } while (false)

class TestLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel level, const std::string& message) override {
        if (level == probe::LogLevel::kError || level == probe::LogLevel::kInfo) {
            messages.push_back(message);
        }
    }

    const std::string* find(const std::string& needle) const {
        for (const auto& message : messages) {
            if (message.find(needle) != std::string::npos) {
                return &message;
            }
        }
        return nullptr;
    }

    std::vector<std::string> messages;
};

class FakeSocket final : public probe::IPacketSocket {
public:
    FakeSocket(std::atomic<bool>& fail_dpi, std::atomic<std::uint64_t>& sends)
        : fail_dpi_(fail_dpi), sends_(sends) {}

    probe::OpResult bind(std::uint32_t ifindex, std::uint16_t, bool) override {
        ifindex_ = ifindex;
        return probe::OpResult::success();
    }

    probe::RxStatus receive(std::uint8_t*, std::size_t, probe::RxInfo&, int) override {
        return probe::RxStatus::kTimeout;
    }

    probe::SendOutcome send(const std::uint8_t*, std::size_t) override {
        sends_.fetch_add(1);
        probe::SendOutcome outcome;
        if (ifindex_ == 1 && fail_dpi_.load()) {
            outcome.status = probe::SendStatus::kLinkError;
            outcome.error_code = ENETDOWN;
        }
        return outcome;
    }

    void close() override {}

private:
    std::atomic<bool>& fail_dpi_;
    std::atomic<std::uint64_t>& sends_;
    std::uint32_t ifindex_ = 0;
};

class FakeNetwork final : public probe::INetworkSystem {
public:
    std::uint32_t interface_index(const std::string& ifname) override {
        if (ifname == "ndpi-out" || ifname == "ndpi-in") {
            return 1;
        }
        if (ifname == "suricata-out" || ifname == "suricata-in") {
            return 2;
        }
        if (ifname == "zeek-out" || ifname == "zeek-in") {
            return 3;
        }
        return 0;
    }

    probe::InterfaceLink query_link(const std::string& ifname) override {
        probe::InterfaceLink link;
        const std::uint32_t index = interface_index(ifname);
        if (index == 0) {
            return link;
        }
        link.exists = true;
        link.admin_up = true;
        link.carrier = true;
        link.peer_resolved = true;
        link.peer_name = ifname == "ndpi-out" ? "ndpi-in" : "peer";
        link.mtu = 1500;
        return link;
    }

    std::uint32_t interface_mtu(const std::string& ifname) override {
        return query_link(ifname).mtu;
    }

    std::vector<std::string> list_interfaces() override { return {}; }

    std::unique_ptr<probe::IPacketSocket> open_packet_socket(std::string&) override {
        return std::make_unique<FakeSocket>(fail_dpi, sends);
    }

    probe::VethOpResult create_veth_pair(const std::string&, const std::string&) override {
        return probe::VethOpResult::success();
    }
    probe::VethOpResult set_mtu(const std::string&, std::uint32_t) override {
        return probe::VethOpResult::success();
    }
    probe::VethOpResult set_up(const std::string&) override {
        return probe::VethOpResult::success();
    }

    std::atomic<bool> fail_dpi{false};
    std::atomic<std::uint64_t> sends{0};
};

bool wait_for(const std::function<bool()>& predicate, int attempts = 200) {
    for (int i = 0; i < attempts; ++i) {
        if (predicate()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return predicate();
}

std::uint64_t dpi_errors(probe::IStats& stats) {
    return stats.snapshot().engines[probe::engine_index(probe::Engine::kDpi)]
        .send_errors.packets;
}

std::uint64_t dpi_sent(probe::IStats& stats) {
    return stats.snapshot().engines[probe::engine_index(probe::Engine::kDpi)].sent.packets;
}

}  // namespace

int main() {
    TestLogger logger;
    FakeNetwork network;
    std::string error;
    auto stats = probe::create_stats(logger, error);
    CHECK(stats != nullptr);
    if (!stats) {
        return 1;
    }
    probe::DispatchConfig config;
    config.create_veth = false;
    config.resolved_veth_mtu = 1500;
    config.veth_mtu = 1500;
    config.health_interval_ms = 60000;
    auto dispatch = probe::create_dispatch(config, network, *stats, logger, error);
    CHECK(dispatch != nullptr);
    if (!dispatch) {
        return 1;
    }
    CHECK(dispatch->start().ok());
    dispatch->check_once();
    CHECK(dispatch->status(probe::Engine::kDpi).state == probe::EngineState::kAvailable);

    network.fail_dpi.store(true);
    std::vector<std::uint8_t> frame(100, 0x42);
    for (int i = 0; i < 10; ++i) {
        dispatch->submit(probe::FrameView{frame.data(), frame.size()});
    }
    CHECK(wait_for([&] { return dpi_errors(*stats) >= 3; }));
    const std::uint64_t errors_before = dpi_errors(*stats);

    dispatch->check_once();
    const probe::EngineStatus failing = dispatch->status(probe::Engine::kDpi);
    CHECK(failing.state == probe::EngineState::kSendFailing);
    const std::string* enter_log = logger.find("entered send_failing");
    CHECK(enter_log != nullptr);
    if (enter_log != nullptr) {
        std::printf("seam send-failing entered: %s\n", enter_log->c_str());
    }

    network.fail_dpi.store(false);
    dispatch->check_once();
    const probe::EngineStatus recovered = dispatch->status(probe::Engine::kDpi);
    CHECK(recovered.state == probe::EngineState::kAvailable);
    const std::string* recovery_log = logger.find("send side recovered on ndpi-out");
    CHECK(recovery_log != nullptr);
    if (recovery_log != nullptr) {
        std::printf("seam send-failing recovered: %s\n", recovery_log->c_str());
    }
    const std::uint64_t errors_after_recovery = dpi_errors(*stats);
    CHECK(errors_after_recovery == errors_before);
    const std::uint64_t sent_before = dpi_sent(*stats);

    for (int i = 0; i < 20; ++i) {
        dispatch->submit(probe::FrameView{frame.data(), frame.size()});
    }
    CHECK(wait_for([&] { return dpi_sent(*stats) > sent_before; }));
    const std::uint64_t sent_after = dpi_sent(*stats);
    const std::uint64_t errors_after_probe = dpi_errors(*stats);
    std::printf("seam send-failing stats: send_errors %llu -> %llu, sent %llu -> %llu\n",
                static_cast<unsigned long long>(errors_before),
                static_cast<unsigned long long>(errors_after_probe),
                static_cast<unsigned long long>(sent_before),
                static_cast<unsigned long long>(sent_after));
    CHECK(errors_after_probe == errors_before);
    CHECK(sent_after > sent_before);

    dispatch->stop();
    return g_failures == 0 ? 0 : 1;
}
