#pragma once

// 审计日志：丢弃/重试/背压/状态变化必须可解释（SPK-04 §7）。
// 按 reason 限频（默认 1 秒一条），同 reason 被抑制的次数在下一条日志中给出；
// 计数由 ConnectorMetrics 提供，日志只用于运维解释。

#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>

#include "probe/types.hpp"

namespace probe {
namespace connector {
namespace internal {

class AuditLog {
public:
    explicit AuditLog(ILogger& logger);

    // 丢弃/背压等异常路径，warn 级，按 reason 限频。
    void drop(const std::string& reason, const std::string& detail);

    // 连接/重连/协议错误等事件，info 级，按 reason 限频。
    void event(const std::string& reason, const std::string& detail);

    // 错误，error 级，按 reason 限频。
    void error(const std::string& reason, const std::string& detail);

    // 状态切换，info 级，不抑制（状态变化必须记录）。
    void state_change(const std::string& detail);

private:
    void log(LogLevel level, const std::string& reason, const std::string& detail,
             bool rate_limit);

    ILogger& logger_;
    std::mutex mutex_;
    std::map<std::string, std::chrono::steady_clock::time_point> last_log_;
    std::map<std::string, std::uint64_t> suppressed_;
};

}  // namespace internal
}  // namespace connector
}  // namespace probe
