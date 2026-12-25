#pragma once

// flow 模块内部的测试注入点（不属于契约）。
// 生产代码不调用；默认走 steady_clock 且不注入失败。

#include <cstdint>

namespace probe {
namespace flow_testing {

using Clock = std::int64_t (*)();

// 设置单调时钟（毫秒）；传 nullptr 恢复 steady_clock。
void set_monotonic_clock(Clock clock) noexcept;

// 注入内部错误：
//   0 = 关闭；1 = 解析后立即抛异常；2 = 识别为 IPv4 分片后抛异常
//       （用于验证分片路径始终 fail-closed）。
void set_failure_injection(unsigned mode) noexcept;

}  // namespace flow_testing
}  // namespace probe
