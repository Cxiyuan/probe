// capture 模块：AF_PACKET 收包（契约 probe/capture.hpp，行为见 02-module-contracts.md 第 1 节）。
//
// 系统访问全部经 INetworkSystem / IPacketSocket（契约要求），模块自身不直接 socket()/recvfrom()/sysfs。

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "probe/capture.hpp"
#include "probe/network.hpp"
#include "probe/types.hpp"

namespace probe {
namespace {

constexpr std::uint16_t kEtherTypeAll = 0x0003;  // ETH_P_ALL，host byte order
constexpr int kReceiveTimeoutMs = 200;           // 契约要求 <= 500，便于 stop() 快速返回
constexpr std::chrono::seconds kExclusionRefreshInterval{1};
constexpr const char* kLoopbackName = "lo";

class Capture final : public ICapture {
public:
    Capture(CaptureConfig config, INetworkSystem& network, ILogger& logger)
        : config_(std::move(config)), network_(network), logger_(logger) {}

    OpResult open() override {
        if (socket_) {
            return OpResult::success();  // 幂等
        }
        if (config_.interface_name.empty()) {
            return failure(OpStatus::kInvalidArgument, "capture: interface_name is required");
        }
        for (const std::string& excluded : config_.exclude_interfaces) {
            if (excluded == config_.interface_name) {
                return failure(OpStatus::kInvalidArgument,
                               "capture: interface " + config_.interface_name +
                                   " is listed in exclude_interfaces (would capture injected frames)");
            }
        }

        std::uint32_t ifindex = 0;
        if (!is_any_interface()) {
            ifindex = network_.interface_index(config_.interface_name);
            if (ifindex == 0) {
                return failure(OpStatus::kInvalidArgument,
                               "capture: interface " + config_.interface_name + " does not exist");
            }
        }

        const OpResult snaplen_result = validate_snaplen();
        if (!snaplen_result.ok()) {
            return snaplen_result;
        }

        // 需求基线 §10：具体接口在绑定前检查管理态，down 就置 up；已 up 不动设备。
        // interface_name == "any" 没有单一接口可管，整步跳过。
        if (!is_any_interface()) {
            const InterfaceLink link = network_.query_link(config_.interface_name);
            if (!link.admin_up) {
                const VethOpResult up_result = network_.set_up(config_.interface_name);
                if (!up_result.ok()) {
                    return failure(OpStatus::kInternal,
                                   "capture: cannot bring interface " + config_.interface_name +
                                       " up (" + veth_op_status_name(up_result.status) +
                                       "): " + up_result.message);
                }
                logger_.log(LogLevel::kInfo,
                            "capture: interface " + config_.interface_name +
                                " was administratively down and has been set up");
            }
            // 需求基线 §8.5 / item 262：启动时关闭四项 offload 并复读校验，关不掉就不启动。
            const OpResult offload_result = disable_offloads();
            if (!offload_result.ok()) {
                return offload_result;
            }
        } else {
            logger_.log(LogLevel::kInfo,
                        "capture: interface is \"any\", offload check skipped (no single device)");
        }

        refresh_exclusions();

        std::string error;
        std::unique_ptr<IPacketSocket> socket = network_.open_packet_socket(error);
        if (!socket) {
            return failure(OpStatus::kInternal,
                           "capture: cannot open AF_PACKET socket: " +
                               (error.empty() ? std::string("unknown error") : error));
        }
        const OpResult bound = socket->bind(ifindex, kEtherTypeAll, config_.promiscuous);
        if (!bound.ok()) {
            return failure(bound.status == OpStatus::kOk ? OpStatus::kInternal : bound.status,
                           "capture: bind failed: " + bound.message);
        }
        socket_ = std::move(socket);
        buffer_.assign(config_.snaplen, 0);
        logger_.log(LogLevel::kInfo,
                    "capture: listening on " + config_.interface_name + " (ifindex " +
                        std::to_string(ifindex) + ", snaplen " + std::to_string(config_.snaplen) +
                        ", excluded " + std::to_string(excluded_ifindices_.size()) + ")");
        return OpResult::success();
    }

    void run(const FrameSink& sink) override {
        if (!socket_) {
            logger_.log(LogLevel::kError, "capture: run() called before open(), returning");
            return;
        }
        while (!stop_requested_.load()) {
            maybe_refresh_exclusions();
            RxInfo info;
            const RxStatus status = socket_->receive(buffer_.data(), buffer_.size(), info,
                                                     kReceiveTimeoutMs);
            if (status == RxStatus::kTimeout) {
                continue;
            }
            if (status == RxStatus::kError) {
                logger_.log(LogLevel::kError, "capture: receive failed, stopping capture loop");
                return;
            }
            if (info.truncated) {
                // 契约：内核报告的截断帧丢弃，不交付、不转发残帧。
                truncated_drops_ += 1;
                if (truncated_drops_ == 1 || truncated_drops_ % 1000 == 0) {
                    logger_.log(LogLevel::kWarn,
                                "capture: dropped truncated frame on ifindex " +
                                    std::to_string(info.ifindex) + " (total " +
                                    std::to_string(truncated_drops_) +
                                    "); snaplen must be >= interface MTU");
                }
                continue;
            }
            if (info.length == 0 || info.length > buffer_.size()) {
                continue;
            }
            if (is_excluded(info.ifindex)) {
                continue;
            }
            FrameView frame;
            frame.data = buffer_.data();
            frame.size = info.length;
            frame.ifindex = info.ifindex;
            sink(frame);
        }
    }

    void stop() override {
        stop_requested_.store(true);
    }

    void close() override {
        socket_.reset();  // 幂等
    }

private:
    // 关闭 gro/lro/tso/gso 并复读确认全关；有改动写 info，无改动不写（§8.5）。
    OpResult disable_offloads() {
        const std::string& ifname = config_.interface_name;
        OffloadState before;
        const OpResult queried = network_.query_offload(ifname, before);
        if (!queried.ok()) {
            return failure(OpStatus::kInternal,
                           "capture: cannot query offload of " + ifname + ": " + queried.message);
        }

        struct Item {
            OffloadFeature feature;
            bool enabled;
        };
        const Item items[4] = {{OffloadFeature::kGro, before.gro},
                               {OffloadFeature::kLro, before.lro},
                               {OffloadFeature::kTso, before.tso},
                               {OffloadFeature::kGso, before.gso}};
        std::string changed;
        for (const Item& item : items) {
            if (!item.enabled) {
                continue;
            }
            const OpResult disabled = network_.disable_offload(ifname, item.feature);
            if (!disabled.ok()) {
                return failure(OpStatus::kInternal,
                               "capture: cannot disable " + std::string(offload_feature_name(item.feature)) +
                                   " on " + ifname + ": " + disabled.message);
            }
            if (!changed.empty()) {
                changed += ", ";
            }
            changed += std::string(offload_feature_name(item.feature)) + " on";
        }

        if (changed.empty()) {
            return OpResult::success();  // 本来就没开，无需复读、不写日志
        }

        // 复读：四项必须全关，否则启动失败（不许"关过就算"）。
        OffloadState after;
        const OpResult rechecked = network_.query_offload(ifname, after);
        if (!rechecked.ok()) {
            return failure(OpStatus::kInternal,
                           "capture: cannot re-check offload of " + ifname + ": " +
                               rechecked.message);
        }
        std::string still_on;
        if (after.gro) {
            still_on += "gro";
        }
        if (after.lro) {
            still_on += still_on.empty() ? "lro" : ", lro";
        }
        if (after.tso) {
            still_on += still_on.empty() ? "tso" : ", tso";
        }
        if (after.gso) {
            still_on += still_on.empty() ? "gso" : ", gso";
        }
        if (!still_on.empty()) {
            return failure(OpStatus::kInternal,
                           "capture: offload still enabled on " + ifname + " after disable: " +
                               still_on);
        }
        if (!changed.empty()) {
            logger_.log(LogLevel::kInfo,
                        "capture: disabled offload on " + ifname + " (was on: " + changed + ")");
        }
        return OpResult::success();
    }

    OpResult failure(OpStatus status, std::string message) const {
        return OpResult::failure(status, std::move(message));
    }

    bool is_any_interface() const {
        return config_.interface_name == "any";
    }

    // 具体接口：snaplen >= interface_mtu；any：>= 候选接口（非 lo、非 exclude）MTU 最大值。
    OpResult validate_snaplen() const {
        if (config_.snaplen == 0) {
            return failure(OpStatus::kInvalidArgument, "capture: snaplen must be greater than 0");
        }
        if (!is_any_interface()) {
            const std::uint32_t mtu = network_.interface_mtu(config_.interface_name);
            if (mtu == 0) {
                // A59：读不到 MTU 就无法保证不截断，宁可拒绝启动也不静默放行。
                return failure(OpStatus::kInvalidArgument,
                               "capture: cannot read MTU of " + config_.interface_name +
                                   "; refusing to start without the snaplen/MTU check");
            }
            if (config_.snaplen < mtu) {
                return failure(OpStatus::kInvalidArgument,
                               "capture: snaplen " + std::to_string(config_.snaplen) +
                                   " is smaller than MTU " + std::to_string(mtu) + " of " +
                                   config_.interface_name);
            }
            return OpResult::success();
        }
        const std::uint32_t max_mtu = candidate_max_mtu();
        if (max_mtu == 0) {
            return failure(OpStatus::kInvalidArgument,
                           "capture: cannot resolve a capture interface MTU for \"any\"");
        }
        if (config_.snaplen < max_mtu) {
            return failure(OpStatus::kInvalidArgument,
                           "capture: snaplen " + std::to_string(config_.snaplen) +
                               " is smaller than the largest candidate interface MTU " +
                               std::to_string(max_mtu));
        }
        return OpResult::success();
    }

    std::uint32_t candidate_max_mtu() const {
        std::uint32_t max_mtu = 0;
        for (const std::string& name : network_.list_interfaces()) {
            if (name == kLoopbackName) {
                continue;
            }
            bool excluded = false;
            for (const std::string& candidate : config_.exclude_interfaces) {
                if (candidate == name) {
                    excluded = true;
                    break;
                }
            }
            if (excluded) {
                continue;
            }
            const std::uint32_t mtu = network_.interface_mtu(name);
            if (mtu > max_mtu) {
                max_mtu = mtu;
            }
        }
        return max_mtu;
    }

    void refresh_exclusions() {
        std::vector<std::uint32_t> resolved;
        resolved.reserve(config_.exclude_interfaces.size());
        for (const std::string& name : config_.exclude_interfaces) {
            const std::uint32_t index = network_.interface_index(name);
            if (index != 0) {
                resolved.push_back(index);
            }
        }
        excluded_ifindices_ = std::move(resolved);
        last_exclusion_refresh_ = std::chrono::steady_clock::now();
    }

    void maybe_refresh_exclusions() {
        const auto now = std::chrono::steady_clock::now();
        if (now - last_exclusion_refresh_ < kExclusionRefreshInterval) {
            return;
        }
        refresh_exclusions();
    }

    bool is_excluded(std::uint32_t ifindex) const {
        for (const std::uint32_t excluded : excluded_ifindices_) {
            if (excluded == ifindex) {
                return true;
            }
        }
        return false;
    }

    CaptureConfig config_;
    INetworkSystem& network_;
    ILogger& logger_;
    std::unique_ptr<IPacketSocket> socket_;
    std::vector<std::uint8_t> buffer_;
    std::vector<std::uint32_t> excluded_ifindices_;
    std::chrono::steady_clock::time_point last_exclusion_refresh_{};
    std::atomic<bool> stop_requested_{false};
    std::uint64_t truncated_drops_ = 0;
};

}  // namespace

std::unique_ptr<ICapture> create_capture(const CaptureConfig& config, INetworkSystem& network,
                                         ILogger& logger, std::string& error) {
    (void)error;  // 构造不会失败；校验在 open() 完成（契约允许 open 返回错误）。
    return std::make_unique<Capture>(config, network, logger);
}

}  // namespace probe
