#pragma once

// 帧解析共享工具（内部实现细节，不属于模块契约）。
//
// filter 快照与 flow 分类器必须使用同一套解析语义：单层 VLAN、IPv4 首部校验、
// 端口只在首分片/未分片的 TCP/UDP 上解析。任何语义变化都应改这里，避免两条
// 路径在畸形帧/分片上出现分歧。
//
// 读取多字节字段一律使用 probe/wire.hpp 的未对齐安全函数。

#include <cstddef>
#include <cstdint>

#include "probe/rule.hpp"
#include "probe/types.hpp"

namespace probe {
namespace packet {

constexpr std::size_t kEthernetHeaderLength = 14;
constexpr std::size_t kVlanTagLength = 4;
constexpr std::size_t kIpv4MinHeaderLength = 20;
constexpr std::uint16_t kEtherTypeIpv4 = 0x0800;
constexpr std::uint16_t kEtherTypeVlan = 0x8100;

enum class L3Kind : std::uint8_t {
    kNonIpv4 = 0,    // 以太头完整且 EtherType 明确不是 IPv4（IPv6/ARP/QinQ 等），
                     // 或帧短到读不出 EtherType。
    kIpv4,           // 以太头 + IPv4 首部完整可解析。
    kMalformedIpv4,  // EtherType 是 0x0800，但 IPv4 首部截断/非法。
};

// 解析结果。非首分片不解析端口；has_ports 仅对未分片或首分片的 TCP/UDP 为 true。
struct Fields {
    L3Kind kind = L3Kind::kNonIpv4;
    bool vlan_present = false;
    std::uint16_t vlan_id = 0;
    std::uint32_t src = 0;
    std::uint32_t dst = 0;
    std::uint8_t proto = kAnyProto;
    std::uint16_t ip_id = 0;
    std::uint16_t fragment_offset_units = 0;  // 8 字节为单位，首片为 0
    bool more_fragments = false;
    bool has_ports = false;
    std::uint16_t src_port = 0;
    std::uint16_t dst_port = 0;

    bool fragmented() const noexcept {
        return fragment_offset_units != 0 || more_fragments;
    }
    bool first_fragment() const noexcept {
        return fragment_offset_units == 0 && more_fragments;
    }
};

// 不做任何内存分配，可在收包线程调用。帧短于以太头时返回 kNonIpv4（与历史行为
// 一致：这类帧只可能被“规则表为空 + default_allow”放行）。
Fields parse(FrameView frame) noexcept;

}  // namespace packet
}  // namespace probe
