#include "logger.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>

namespace probe {
namespace {

bool iequals(std::string_view lhs, std::string_view rhs) noexcept {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        char a = lhs[i];
        char b = rhs[i];
        if (a >= 'A' && a <= 'Z') {
            a = static_cast<char>(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = static_cast<char>(b - 'A' + 'a');
        }
        if (a != b) {
            return false;
        }
    }
    return true;
}

}  // namespace

Logger::Logger(LogLevel min_level) : min_level_(static_cast<int>(min_level)) {}

void Logger::set_level(LogLevel level) noexcept {
    min_level_.store(static_cast<int>(level), std::memory_order_relaxed);
}

LogLevel Logger::level() const noexcept {
    return static_cast<LogLevel>(min_level_.load(std::memory_order_relaxed));
}

void Logger::log(LogLevel level, const std::string& message) {
    if (static_cast<int>(level) < min_level_.load(std::memory_order_relaxed)) {
        return;
    }

    using std::chrono::duration_cast;
    using std::chrono::milliseconds;
    using std::chrono::seconds;
    using std::chrono::system_clock;

    const auto now = system_clock::now();
    const auto whole_seconds = std::chrono::time_point_cast<seconds>(now);
    const std::time_t when = system_clock::to_time_t(whole_seconds);
    std::tm utc{};
    gmtime_r(&when, &utc);
    const auto millis = duration_cast<milliseconds>(now - whole_seconds).count();

    // 缓冲区需覆盖 GCC 对 %d 最坏情况（任意 int）的估算，避免 -Wformat-truncation。
    char stamp[96];
    std::snprintf(stamp, sizeof(stamp), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min,
                  utc.tm_sec, static_cast<int>(millis));

    std::lock_guard<std::mutex> lock(mutex_);
    std::fprintf(stderr, "%s [%s] %s\n", stamp, log_level_name(level), message.c_str());
    std::fflush(stderr);
}

bool parse_log_level(std::string_view text, LogLevel& out) noexcept {
    if (iequals(text, "trace")) {
        out = LogLevel::kTrace;
        return true;
    }
    if (iequals(text, "debug")) {
        out = LogLevel::kDebug;
        return true;
    }
    if (iequals(text, "info")) {
        out = LogLevel::kInfo;
        return true;
    }
    if (iequals(text, "warn") || iequals(text, "warning")) {
        out = LogLevel::kWarn;
        return true;
    }
    if (iequals(text, "error")) {
        out = LogLevel::kError;
        return true;
    }
    return false;
}

}  // namespace probe
