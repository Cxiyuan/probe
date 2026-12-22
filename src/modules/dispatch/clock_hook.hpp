#pragma once

// dispatch 模块内部的单调时钟注入点（仅测试使用，不属于契约）。
// 生产代码不调用 set_monotonic_clock()，默认走 steady_clock。
// 存在的原因：burst 窗口要按"读取时刻"判定过期，单测需要在毫秒级内模拟
// 10 秒 / 30 秒静默，靠真实 sleep 会让用例慢到不可接受。

#include <cstdint>
#include <functional>

namespace probe {
namespace dispatch_testing {

void set_monotonic_clock(std::function<std::int64_t()> clock);
std::int64_t monotonic_millis();

}  // namespace dispatch_testing
}  // namespace probe
