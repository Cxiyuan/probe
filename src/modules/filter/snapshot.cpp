// 不可变规则快照与帧解析（语义见 docs/interfaces/01-rule-model.md 第 2 节）。

#include "snapshot.hpp"

#include <algorithm>
#include <utility>

#include "probe/wire.hpp"

namespace probe {
namespace filter_internal {
namespace {

constexpr std::size_t kEthernetHeaderLength = 14;
constexpr std::size_t kVlanTagLength = 4;
constexpr std::size_t kIpv4MinHeaderLength = 20;
constexpr std::uint16_t kEtherTypeIpv4 = 0x0800;
constexpr std::uint16_t kEtherTypeVlan = 0x8100;
constexpr std::uint8_t kIpProtoTcp = 6;
constexpr std::uint8_t kIpProtoUdp = 17;

bool rule_matches(const CompiledRule& rule, const FrameFields& fields) noexcept {
    if (rule.proto != kAnyProto && rule.proto != fields.proto) {
        return false;
    }
    if ((fields.src & rule.src_mask) != rule.src_net) {
        return false;
    }
    if ((fields.dst & rule.dst_mask) != rule.dst_net) {
        return false;
    }
    if (rule.dst_port != kAnyPort) {
        if (!fields.has_port || fields.dst_port != rule.dst_port) {
            return false;
        }
    }
    return true;
}

}  // namespace

FrameFields parse_frame(FrameView frame) noexcept {
    FrameFields fields;
    if (frame.data == nullptr || frame.size < kEthernetHeaderLength) {
        return fields;
    }
    const std::uint8_t* data = frame.data;
    const std::size_t size = frame.size;
    std::uint16_t ether_type = wire::be16(data + 12);
    std::size_t l3_offset = kEthernetHeaderLength;
    if (ether_type == kEtherTypeVlan) {
        // 单层 802.1Q：跳过 4 字节标签后按内层 EtherType 解析；QinQ(0x88a8) 不支持，
        // 与其它非 IPv4 帧一样只可能被四元素全 any 的规则命中。
        if (size < kEthernetHeaderLength + kVlanTagLength) {
            return fields;
        }
        ether_type = wire::be16(data + 16);
        l3_offset = kEthernetHeaderLength + kVlanTagLength;
    }
    if (ether_type != kEtherTypeIpv4) {
        return fields;
    }
    if (size < l3_offset + kIpv4MinHeaderLength) {
        return fields;
    }
    const std::uint8_t version_ihl = data[l3_offset];
    if ((version_ihl >> 4) != 4) {
        return fields;
    }
    const std::size_t header_length = static_cast<std::size_t>(version_ihl & 0x0F) * 4;
    if (header_length < kIpv4MinHeaderLength || size < l3_offset + header_length) {
        return fields;
    }
    const std::uint16_t total_length = wire::be16(data + l3_offset + 2);
    if (total_length < header_length) {
        return fields;
    }
    const std::size_t ip_end = std::min(size, l3_offset + static_cast<std::size_t>(total_length));
    const std::uint16_t fragment_offset = static_cast<std::uint16_t>(wire::be16(data + l3_offset + 6) &
                                                                   0x1FFFu);

    fields.has_ipv4 = true;
    fields.proto = data[l3_offset + 9];
    fields.src = wire::be32(data + l3_offset + 12);
    fields.dst = wire::be32(data + l3_offset + 16);

    if (fragment_offset != 0) {
        // 非首分片不解析端口（01-rule-model 2.2）。
        return fields;
    }
    if (fields.proto != kIpProtoTcp && fields.proto != kIpProtoUdp) {
        return fields;
    }
    const std::size_t l4_offset = l3_offset + header_length;
    if (l4_offset + 4 > ip_end) {
        return fields;
    }
    fields.dst_port = wire::be16(data + l4_offset + 2);
    fields.has_port = true;
    return fields;
}

Snapshot::Snapshot(std::vector<CompiledRule> rules, bool default_allow)
    : rules_(std::move(rules)), default_allow_(default_allow) {
    for (const CompiledRule& rule : rules_) {
        if (rule.src_mask == 0u && rule.dst_mask == 0u && rule.dst_port == kAnyPort &&
            rule.proto == kAnyProto) {
            all_any_present_ = true;
            break;
        }
    }
}

bool Snapshot::matches(FrameView frame) const noexcept {
    // 规则表为空：所有帧（含非 IPv4 与截断帧）按默认动作处理。
    if (rules_.empty()) {
        return default_allow_;
    }
    // 不足 14 字节的帧连 EtherType 都读不到，任何规则（含全通配）都不命中。
    if (frame.data == nullptr || frame.size < kEthernetHeaderLength) {
        return false;
    }
    const FrameFields fields = parse_frame(frame);
    if (!fields.has_ipv4) {
        return all_any_present_;
    }
    for (const CompiledRule& rule : rules_) {
        if (rule_matches(rule, fields)) {
            return true;
        }
    }
    return false;
}

std::size_t Snapshot::rule_count() const noexcept {
    return rules_.size();
}

bool Snapshot::default_allow() const noexcept {
    return default_allow_;
}

}  // namespace filter_internal
}  // namespace probe
