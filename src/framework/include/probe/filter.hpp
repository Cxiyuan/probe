#pragma once

// 过滤模块契约（contract-v1）。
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
    virtual bool matches(FrameView frame) const noexcept = 0;
    virtual std::size_t rule_count() const noexcept = 0;
    virtual bool default_allow() const noexcept = 0;
};

class IFilter {
public:
    virtual ~IFilter() = default;

    // 校验并规范化单条规则。失败返回错误，output 未定义。
    virtual OpResult normalize(const RuleInput& input, Rule& output) = 0;

    // 用一组已规范化的规则构建不可变快照（不校验，调用方保证已 normalize）。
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
