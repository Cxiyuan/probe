#include "probe/business.hpp"

#include <exception>
#include <utility>

#include "probe/stats.hpp"
#include "probe/text.hpp"

namespace probe {
namespace {

constexpr std::size_t kMaxBusinessErrorBytes = 512;
constexpr const char* kKafkaUnavailableReason = "kafka_unavailable";

}  // namespace

BusinessController::BusinessController(const ConnectorStateConfig& config,
                                       BusinessControlOptions options, IStats& stats,
                                       ILogger& logger, IBusinessActions& actions)
    : config_(config),
      options_(options),
      stats_(stats),
      logger_(logger),
      actions_(actions) {
    status_.control_enabled = control_enabled();
}

bool BusinessController::control_enabled() const noexcept {
    return config_.enabled && config_.control_business;
}

BusinessStatus BusinessController::status() const {
    std::lock_guard<std::mutex> guard(mutex_);
    return status_;
}

void BusinessController::initialize(std::int64_t now_ms) {
    const ConnectorObservation observation = observe_connector_state(config_);
    std::lock_guard<std::mutex> guard(mutex_);
    status_.control_enabled = control_enabled();
    const bool startup_stopped =
        control_enabled() && connector_observation_fresh(observation) &&
        observation.state == "C";
    if (!control_enabled()) {
        logger_.log(LogLevel::kInfo,
                    "business: control disabled (connector_state.enabled/control_business); "
                    "connector state is observe-only");
    }
    if (!startup_stopped) {
        // 无 connector / stale / fresh A / 控制关闭：按部署常态启动业务。
        start_locked(now_ms);
        return;
    }

    // 启动即 fresh C：不创建 capture，只把 spool 收尾到 stopped（不产生新段）。
    logger_.log(LogLevel::kInfo,
                "business: startup observes fresh connector C; starting with business stopped");
    stop_locked(now_ms, kKafkaUnavailableReason);
}

void BusinessController::poll(std::int64_t now_ms) {
    const ConnectorObservation observation = observe_connector_state(config_);
    std::lock_guard<std::mutex> guard(mutex_);
    status_.control_enabled = control_enabled();
    if (!control_enabled()) {
        return;  // 只观测/展示，不执行停/恢复动作
    }
    if (!connector_observation_fresh(observation)) {
        // unknown/unavailable/stale：不动作。stopped 时保持 stopped，只有 fresh A 恢复。
        return;
    }
    if (observation.state == "C") {
        if (status_.state == BusinessState::kRunning ||
            status_.state == BusinessState::kStarting) {
            stop_locked(now_ms, kKafkaUnavailableReason);
        }
        return;
    }
    if (status_.state == BusinessState::kStopped) {
        start_locked(now_ms);
        return;
    }
    if (status_.state == BusinessState::kStarting && now_ms >= next_retry_ms_) {
        // capture open 失败后的有限频率重试（只在 fresh A 下进行）。
        start_locked(now_ms);
    }
}

void BusinessController::start_locked(std::int64_t now_ms) {
    // 恢复耗时：从 stopped 的进入时间算起；starting 内的重试保留起点不重置。
    if (status_.state == BusinessState::kStopped) {
        recovery_started_ms_ = status_.since_ms;
    }
    transition_locked(now_ms, BusinessState::kStarting, CaptureRuntimeState::kStarting,
                      std::string(), std::string());
    std::string error;
    OpResult result;
    try {
        result = actions_.start_business(error);
    } catch (const std::exception& ex) {
        result = OpResult::failure(OpStatus::kInternal, ex.what());
    } catch (...) {
        result = OpResult::failure(OpStatus::kInternal, "unknown exception");
    }
    if (result.ok()) {
        next_retry_ms_ = 0;
        const std::int64_t recovery_started = recovery_started_ms_;
        recovery_started_ms_ = 0;
        transition_locked(now_ms, BusinessState::kRunning, CaptureRuntimeState::kRunning,
                          std::string(), std::string());
        if (recovery_started > 0 && now_ms >= recovery_started) {
            logger_.log(LogLevel::kInfo, "business: recovered after " +
                                             std::to_string(now_ms - recovery_started) + " ms");
        }
        return;
    }
    note_error_locked(error.empty() ? result.message : error,
                      CaptureRuntimeState::kStopped);
    next_retry_ms_ = now_ms + static_cast<std::int64_t>(options_.retry_interval_ms);
}

void BusinessController::stop_locked(std::int64_t now_ms, const std::string& reason) {
    recovery_started_ms_ = 0;
    transition_locked(now_ms, BusinessState::kStopping, CaptureRuntimeState::kStopping,
                      reason, std::string());
    std::string error;
    OpResult result;
    try {
        result = actions_.stop_business(error);
    } catch (const std::exception& ex) {
        result = OpResult::failure(OpStatus::kInternal, ex.what());
    } catch (...) {
        result = OpResult::failure(OpStatus::kInternal, "unknown exception");
    }
    const std::string message =
        result.ok() ? std::string() : (error.empty() ? result.message : error);
    transition_locked(now_ms, BusinessState::kStopped, CaptureRuntimeState::kStopped,
                      reason, message);
}

void BusinessController::transition_locked(std::int64_t now_ms, BusinessState state,
                                           CaptureRuntimeState capture,
                                           const std::string& reason,
                                           const std::string& last_error) {
    const BusinessState previous = status_.state;
    status_.state = state;
    status_.capture_state = capture;
    status_.reason = reason;
    status_.last_error = sanitize_utf8(last_error, kMaxBusinessErrorBytes);
    // since_ms 表示“进入当前状态的时间”：starting 内的重试失败不刷新它。
    if (previous != state) {
        status_.since_ms = now_ms;
    }
    publish_locked();
    if (previous == state) {
        return;
    }
    std::string message = std::string("business: ") + business_state_name(previous) +
                          " -> " + business_state_name(state);
    if (!reason.empty()) {
        message += " (reason=" + reason + ")";
    }
    if (!status_.last_error.empty()) {
        message += " (last_error=" + status_.last_error + ")";
    }
    logger_.log(LogLevel::kInfo, message);
}

void BusinessController::note_error_locked(const std::string& message,
                                           CaptureRuntimeState capture) {
    // 状态未变：since_ms 保持进入 starting 的时间。
    status_.capture_state = capture;
    status_.last_error = sanitize_utf8(message, kMaxBusinessErrorBytes);
    publish_locked();
    logger_.log(LogLevel::kWarn, "business: start failed: " + status_.last_error);
}

void BusinessController::publish_locked() { stats_.on_business_status(status_); }

}  // namespace probe
