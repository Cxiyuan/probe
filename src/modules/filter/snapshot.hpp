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

class Snapshot final : public FilterSnapshot {
public:
    Snapshot(std::vector<CompiledRule> rules, bool default_allow);

    bool matches(FrameView frame) const noexcept override;
    bool matches_flow(FrameView frame) const noexcept override;
    std::size_t rule_count() const noexcept override;
    bool default_allow() const noexcept override;

private:
    std::vector<CompiledRule> rules_;
    bool default_allow_ = true;
    bool all_any_present_ = false;
};

}  // namespace filter_internal
}  // namespace probe
