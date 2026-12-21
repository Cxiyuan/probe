#pragma once

#include <atomic>
#include <mutex>
#include <string>
#include <string_view>

#include "probe/types.hpp"

namespace probe {

// 框架内置日志实现：线程安全，输出到 stderr，格式：
//   2026-12-21T14:00:00.123Z [info] message
class Logger final : public ILogger {
public:
    explicit Logger(LogLevel min_level);

    void set_level(LogLevel level) noexcept;
    LogLevel level() const noexcept;

    void log(LogLevel level, const std::string& message) override;

private:
    std::atomic<int> min_level_;
    std::mutex mutex_;
};

// 解析 trace/debug/info/warn/error（大小写不敏感）。失败返回 false。
bool parse_log_level(std::string_view text, LogLevel& out) noexcept;

}  // namespace probe
