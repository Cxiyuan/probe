#pragma once

#include <cstdint>
#include <string>

#include "probe/capture.hpp"
#include "probe/dispatch.hpp"
#include "probe/network.hpp"
#include "probe/types.hpp"

namespace probe {

struct VethMtuResolution {
    std::uint32_t capture_mtu = 0;
    std::uint32_t veth_mtu = 0;
    bool inherit = false;
};

// 抓包接口 MTU：具体网卡读该网卡；interface_name=="any" 时取非 lo、非 exclude_interfaces
// 候选接口 MTU 的最大值，并 cap 到 65535。取不到返回 0 并写 error。
std::uint32_t resolve_capture_mtu(const CaptureConfig& capture, INetworkSystem& network,
                                  std::string& error);

// 校验 snaplen >= 抓包接口 MTU，并按配置（0=继承）计算 veth MTU。
// 失败返回 kInvalidArgument，message 说明原因。
OpResult resolve_veth_mtu(const CaptureConfig& capture, INetworkSystem& network,
                          std::uint32_t configured_veth_mtu, VethMtuResolution& out);

}  // namespace probe
