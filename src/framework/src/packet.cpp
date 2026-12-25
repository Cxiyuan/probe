// 共享帧解析：filter 快照与 flow 分类器共用（见 probe/packet.hpp）。

#include "probe/packet.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>

#include "probe/rule.hpp"
#include "probe/types.hpp"
#include "probe/wire.hpp"

namespace probe {
namespace packet {

Fields parse(FrameView frame) noexcept {
    Fields fields;
    if (frame.data == nullptr || frame.size < kEthernetHeaderLength) {
        return fields;
    }
    const std::uint8_t* data = frame.data;
    const std::size_t size = frame.size;
    std::uint16_t ether_type = wire::be16(data + 12);
    std::size_t l3_offset = kEthernetHeaderLength;
    if (ether_type == kEtherTypeVlan) {
        // 单层 802.1Q；QinQ(0x88a8) 按非 IPv4 处理。
        if (size < kEthernetHeaderLength + kVlanTagLength) {
            return fields;
        }
        const std::uint16_t tci = wire::be16(data + kEthernetHeaderLength);
        fields.vlan_present = true;
        fields.vlan_id = static_cast<std::uint16_t>(tci & 0x0FFFu);
        ether_type = wire::be16(data + 16);
        l3_offset = kEthernetHeaderLength + kVlanTagLength;
    }
    if (ether_type != kEtherTypeIpv4) {
        fields.kind = L3Kind::kNonIpv4;
        return fields;
    }
    // 以太头声明 IPv4，但首部残缺/非法时不得退化成“读不懂就放行”。
    if (size < l3_offset + kIpv4MinHeaderLength) {
        fields.kind = L3Kind::kMalformedIpv4;
        return fields;
    }
    const std::uint8_t version_ihl = data[l3_offset];
    if ((version_ihl >> 4) != 4) {
        fields.kind = L3Kind::kMalformedIpv4;
        return fields;
    }
    const std::size_t header_length = static_cast<std::size_t>(version_ihl & 0x0F) * 4;
    if (header_length < kIpv4MinHeaderLength || size < l3_offset + header_length) {
        fields.kind = L3Kind::kMalformedIpv4;
        return fields;
    }
    const std::uint16_t total_length = wire::be16(data + l3_offset + 2);
    if (total_length < header_length) {
        fields.kind = L3Kind::kMalformedIpv4;
        return fields;
    }
    const std::size_t ip_end = std::min(size, l3_offset + static_cast<std::size_t>(total_length));
    const std::uint16_t flags_fragment = wire::be16(data + l3_offset + 6);

    fields.kind = L3Kind::kIpv4;
    fields.proto = data[l3_offset + 9];
    fields.src = wire::be32(data + l3_offset + 12);
    fields.dst = wire::be32(data + l3_offset + 16);
    fields.ip_id = wire::be16(data + l3_offset + 4);
    fields.fragment_offset_units = static_cast<std::uint16_t>(flags_fragment & 0x1FFFu);
    fields.more_fragments = (flags_fragment & 0x2000u) != 0u;

    if (fields.fragment_offset_units != 0) {
        // 非首分片不解析端口（01-rule-model 2.2）。
        return fields;
    }
    if (fields.proto != kTcpProto && fields.proto != kUdpProto) {
        return fields;
    }
    const std::size_t l4_offset = l3_offset + header_length;
    if (l4_offset + 4 > ip_end) {
        return fields;
    }
    fields.src_port = wire::be16(data + l4_offset);
    fields.dst_port = wire::be16(data + l4_offset + 2);
    fields.has_ports = true;
    return fields;
}

}  // namespace packet
}  // namespace probe
