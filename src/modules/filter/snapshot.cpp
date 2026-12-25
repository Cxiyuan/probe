// 不可变规则快照与双向匹配（语义见 docs/interfaces/01-rule-model.md 与
// src/core/flow/DESIGN.md 第 5 节）。

#include "snapshot.hpp"

#include <cstddef>
#include <cstdint>
#include <utility>

#include "probe/packet.hpp"
#include "probe/rule.hpp"

namespace probe {
namespace filter_internal {
namespace {

bool rule_matches(const CompiledRule& rule, const packet::Fields& fields,
                  bool reverse) noexcept {
    if (rule.proto != kAnyProto && rule.proto != fields.proto) {
        return false;
    }
    const std::uint32_t src = reverse ? fields.dst : fields.src;
    const std::uint32_t dst = reverse ? fields.src : fields.dst;
    if ((src & rule.src_mask) != rule.src_net) {
        return false;
    }
    if ((dst & rule.dst_mask) != rule.dst_net) {
        return false;
    }
    if (rule.dst_port != kAnyPort) {
        if (!fields.has_ports) {
            return false;
        }
        const std::uint16_t port = reverse ? fields.src_port : fields.dst_port;
        if (port != rule.dst_port) {
            return false;
        }
    }
    return true;
}

}  // namespace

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
    if (frame.data == nullptr || frame.size < packet::kEthernetHeaderLength) {
        return false;
    }
    const packet::Fields fields = packet::parse(frame);
    if (fields.kind == packet::L3Kind::kNonIpv4) {
        // 只有“以太头完整且 EtherType 明确非 IPv4”的帧才允许被全通配规则放行。
        return all_any_present_;
    }
    if (fields.kind == packet::L3Kind::kMalformedIpv4) {
        // 畸形/截断 IPv4 不命中任何规则（含全通配）。
        return false;
    }
    for (const CompiledRule& rule : rules_) {
        if (rule_matches(rule, fields, false)) {
            return true;
        }
    }
    return false;
}

bool Snapshot::matches_flow(FrameView frame) const noexcept {
    // 与 matches() 相同的输入校验与空表语义；IPv4 上再做一次交换五元组的回程评估。
    if (rules_.empty()) {
        return default_allow_;
    }
    if (frame.data == nullptr || frame.size < packet::kEthernetHeaderLength) {
        return false;
    }
    const packet::Fields fields = packet::parse(frame);
    if (fields.kind == packet::L3Kind::kNonIpv4) {
        return all_any_present_;
    }
    if (fields.kind == packet::L3Kind::kMalformedIpv4) {
        return false;
    }
    for (const CompiledRule& rule : rules_) {
        if (rule_matches(rule, fields, false) || rule_matches(rule, fields, true)) {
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
