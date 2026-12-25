#pragma once

// connector 进程日志：与 probe 框架格式一致，输出 stderr。
//  2026-12-25T12:34:56.789Z [info] message

#include <atomic>
#include <mutex>
#include <string>

#include "probe/types.hpp"

namespace probe {
namespace connector {
namespace internal {

class StderrLogger final : public ILogger {
public:
    explicit StderrLogger(LogLevel min_level);

    void set_level(LogLevel level) noexcept;
    void log(LogLevel level, const std::string& message) override;

private:
    std::atomic<int> min_level_;
    std::mutex mutex_;
};

bool parse_log_level(const std::string& text, LogLevel& out) noexcept;

}  // namespace internal
}  // namespace connector
}  // namespace probe
