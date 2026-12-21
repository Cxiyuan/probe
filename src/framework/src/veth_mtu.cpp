#include "veth_mtu.hpp"

#include <algorithm>
#include <string>
#include <vector>

namespace probe {
namespace {

bool is_excluded(const CaptureConfig& capture, const std::string& ifname) {
    return std::find(capture.exclude_interfaces.begin(), capture.exclude_interfaces.end(),
                     ifname) != capture.exclude_interfaces.end();
}

}  // namespace

std::uint32_t resolve_capture_mtu(const CaptureConfig& capture, INetworkSystem& network,
                                  std::string& error) {
    if (capture.interface_name.empty()) {
        error = "capture.interface is empty";
        return 0;
    }

    if (capture.interface_name != "any") {
        const InterfaceLink link = network.query_link(capture.interface_name);
        if (!link.exists) {
            error = "capture interface not found: " + capture.interface_name;
            return 0;
        }
        if (link.mtu == 0) {
            error = "cannot read MTU for capture interface: " + capture.interface_name;
            return 0;
        }
        return link.mtu;
    }

    std::uint32_t max_mtu = 0;
    for (const auto& name : network.list_interfaces()) {
        if (name == "lo" || is_excluded(capture, name)) {
            continue;
        }
        const InterfaceLink link = network.query_link(name);
        if (!link.exists || link.mtu == 0) {
            continue;
        }
        max_mtu = std::max(max_mtu, link.mtu);
    }
    if (max_mtu == 0) {
        error = "no candidate interface MTU for capture.interface=any";
        return 0;
    }
    return std::min<std::uint32_t>(max_mtu, 65535);
}

OpResult resolve_veth_mtu(const CaptureConfig& capture, INetworkSystem& network,
                          std::uint32_t configured_veth_mtu, VethMtuResolution& out) {
    std::string error;
    const std::uint32_t capture_mtu = resolve_capture_mtu(capture, network, error);
    if (capture_mtu == 0) {
        return OpResult::failure(OpStatus::kInvalidArgument, error);
    }
    if (capture.snaplen < capture_mtu) {
        return OpResult::failure(
            OpStatus::kInvalidArgument,
            "capture.snaplen (" + std::to_string(capture.snaplen) +
                ") is smaller than capture interface MTU (" + std::to_string(capture_mtu) + ")");
    }

    out.capture_mtu = capture_mtu;
    if (configured_veth_mtu == 0) {
        out.inherit = true;
        out.veth_mtu = std::min<std::uint32_t>(capture_mtu, 65535);
        return OpResult::success();
    }

    if (configured_veth_mtu < capture_mtu) {
        return OpResult::failure(
            OpStatus::kInvalidArgument,
            "dispatch.veth_mtu (" + std::to_string(configured_veth_mtu) +
                ") is smaller than capture interface MTU (" + std::to_string(capture_mtu) + ")");
    }
    out.inherit = false;
    out.veth_mtu = configured_veth_mtu;
    return OpResult::success();
}

}  // namespace probe
