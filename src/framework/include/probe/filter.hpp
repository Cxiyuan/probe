#pragma once

// 过滤模块契约（contract-v1.4.0）。
// 规范化与匹配语义见 docs/interfaces/01-rule-model.md。

#include <cstddef>
#include <memory>
#include <string>
#include <vector>

#include "probe/rule.hpp"
#include "probe/types.hpp"

namespace probe {

struct FilterConfig {
    // 规则表为空时的默认动作：true = 全放行，false = 全丢弃。
    bool default_allow_when_empty = true;
    // 允许的最大规则数（由 RuleService 在写入前检查）。
    std::size_t max_rules = 10000;
};

// 不可变规则快照。实现必须允许任意线程并发调用 matches()。
class FilterSnapshot {
public:
    virtual ~FilterSnapshot() = default;

    // 过滤匹配语义：
    //  - 规则表为空：返回构造时的 default_allow（对包括非 IPv4 在内的所有帧）。
    //  - 规则表非空：IPv4 帧逐条匹配（规则内 AND、规则间 OR）；非 IPv4 帧只可能被
    //    四元素全为 "any" 的规则命中。
    // 实现不得抛出异常；解析失败/截断帧视为不命中。
    //
    // 帧解析约束（linux/amd64，小端）：FrameView::data 无对齐保证，读取 EtherType、
    // IPv4 字段、端口等多字节整数必须使用 probe/wire.hpp 的未对齐安全函数（memcpy），
    // 禁止 reinterpret_cast/直接解引用为 uint16_t/uint32_t。
    virtual bool matches(FrameView frame) const noexcept = 0;

    // 流级双向判定（FEAT-01）。按 client/server 语义对同一帧做两次评估：
    //   正向：包源 IP ∈ src_cidr、包目的 IP ∈ dst_cidr、包目的端口 == dst_port；
    //   回程：包源 IP ∈ dst_cidr、包目的 IP ∈ src_cidr、包源端口 == dst_port；
    // 任一命中即允许。canonical 五元组方向不参与规则评估。
    //
    // 仅用于流首包决策；已建流由 flow 表复用决策，不再调用。默认实现退化为单向
    // matches()，供旧快照/测试替身平滑迁移；生产 Snapshot 覆盖为双向语义。
    // 与 matches() 一样不得抛出异常。
    virtual bool matches_flow(FrameView frame) const noexcept { return matches(frame); }

    virtual std::size_t rule_count() const noexcept = 0;
    virtual bool default_allow() const noexcept = 0;
};

class IFilter {
public:
    virtual ~IFilter() = default;

    // 校验并规范化单条规则。失败返回错误，output 未定义。
    virtual OpResult normalize(const RuleInput& input, Rule& output) = 0;

    // 用一组已规范化的规则构建不可变快照（不校验四元素格式，调用方保证已 normalize）。
    // rules.size() > config.max_rules 时返回 kLimitExceeded（RuleService 也会预检）。
    // 失败时 result 置错误并返回 nullptr。
    virtual std::shared_ptr<const FilterSnapshot> build(const std::vector<Rule>& rules,
                                                       OpResult& result) = 0;

    // 原子读取当前快照（无用户态互斥锁）。任何线程可调用。
    virtual std::shared_ptr<const FilterSnapshot> current() const = 0;

    // 原子替换快照（读写分离：写侧构建完整新快照后一次性发布）。
    virtual void replace(std::shared_ptr<const FilterSnapshot> snapshot) = 0;
};

std::unique_ptr<IFilter> create_filter(const FilterConfig& config, ILogger& logger,
                                       std::string& error);

}  // namespace probe
