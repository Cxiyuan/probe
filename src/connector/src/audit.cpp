#include "audit.hpp"

#include "probe/connector/text.hpp"

namespace probe {
namespace connector {
namespace internal {
namespace {

constexpr auto kRateLimit = std::chrono::seconds(1);

}  // namespace

AuditLog::AuditLog(ILogger& logger) : logger_(logger) {}

void AuditLog::drop(const std::string& reason, const std::string& detail) {
    log(LogLevel::kWarn, reason, detail, true);
}

void AuditLog::event(const std::string& reason, const std::string& detail) {
    log(LogLevel::kInfo, reason, detail, true);
}

void AuditLog::error(const std::string& reason, const std::string& detail) {
    log(LogLevel::kError, reason, detail, true);
}

void AuditLog::state_change(const std::string& detail) {
    log(LogLevel::kInfo, "state_change", detail, false);
}

void AuditLog::log(LogLevel level, const std::string& reason, const std::string& detail,
                   bool rate_limit) {
    const std::string clean_reason = sanitize_text(reason, 48);
    std::uint64_t suppressed = 0;
    if (rate_limit) {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = std::chrono::steady_clock::now();
        const auto found = last_log_.find(clean_reason);
        if (found != last_log_.end() && now - found->second < kRateLimit) {
            ++suppressed_[clean_reason];
            return;
        }
        last_log_[clean_reason] = now;
        const auto pending = suppressed_.find(clean_reason);
        if (pending != suppressed_.end()) {
            suppressed = pending->second;
            suppressed_.erase(pending);
        }
    }
    std::string message = "audit: reason=" + clean_reason;
    const std::string clean_detail = sanitize_text(detail, 240);
    if (!clean_detail.empty()) {
        message += " detail=" + clean_detail;
    }
    if (suppressed > 0) {
        message += " suppressed=" + std::to_string(suppressed);
    }
    logger_.log(level, message);
}

}  // namespace internal
}  // namespace connector
}  // namespace probe
