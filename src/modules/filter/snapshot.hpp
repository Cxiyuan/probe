#pragma once

// filter 模块内部的不可变快照实现。
// 匹配语义见 docs/interfaces/01-rule-model.md 第 2 节；契约接口见 probe/filter.hpp。

#include <cstddef>
#include <cstdint>
#include <vector>

#include "probe/filter.hpp"
#include "probe/types.hpp"

namespace probe {
namespace filter_internal {

// 规则规范形式预解析后的形态：掩码为 0 即 any。
struct CompiledRule {
    std::uint32_t src_net = 0;
    std::uint32_t src_mask = 0;
    std::uint32_t dst_net = 0;
    std::uint32_t dst_mask = 0;
    std::uint16_t dst_port = kAnyPort;
    std::uint8_t proto = kAnyProto;
};

// 帧解析结果。has_ipv4 为 false 表示非 IPv4 或畸形的 IPv4 首部（视为无任何可匹配字段）。
struct FrameFields {
    bool has_ipv4 = false;
    std::uint32_t src = 0;
    std::uint32_t dst = 0;
    std::uint8_t proto = kAnyProto;
    bool has_port = false;
    std::uint16_t dst_port = 0;
};

// 解析二层帧到可匹配字段；不做任何内存分配，可在收包线程调用。
FrameFields parse_frame(FrameView frame) noexcept;

class Snapshot final : public FilterSnapshot {
public:
    Snapshot(std::vector<CompiledRule> rules, bool default_allow);

    bool matches(FrameView frame) const noexcept override;
    std::size_t rule_count() const noexcept override;
    bool default_allow() const noexcept override;

private:
    std::vector<CompiledRule> rules_;
    bool default_allow_ = true;
    bool all_any_present_ = false;
};

}  // namespace filter_internal
}  // namespace probe
