#pragma once

// store 模块内部工具：规范形式校验与时间戳。
// 说明：store 不依赖 filter 模块（模块相互独立），这里只校验"库中数据是否已是规范形式"，
// 不做任意输入的归一化 —— 归一化是 filter 的职责，这里判断的是"库是否被外部破坏"。

#include <cstdint>
#include <string>

#include "probe/rule.hpp"

namespace probe {
namespace store_internal {

// "any" 或 "a.b.c.d/len"（len 1..32、无前导零、host 位已清零）。
bool is_canonical_cidr(const std::string& text) noexcept;

// proto 必须是 0 / 6 / 17。
bool is_canonical_proto(std::uint8_t proto) noexcept;

// 整条规则是否符合规范形式（用于 list 时识别库损坏、insert/update 前防御性校验）。
bool is_canonical_rule(const Rule& rule) noexcept;

// UTC ISO-8601，毫秒精度，形如 2026-12-21T02:11:22.123Z（01-rule-model 4.4）。
std::string utc_now_iso8601_ms();

}  // namespace store_internal
}  // namespace probe
