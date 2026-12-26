#include "probe/business.hpp"

#include <chrono>
#include <exception>
#include <utility>

#include "probe/stats.hpp"
#include "probe/text.hpp"

namespace probe {
namespace {

constexpr std::size_t kMaxBusinessErrorBytes = 512;
constexpr const char* kKafkaUnavailableReason = "kafka_unavailable";

std::int64_t system_epoch_ms() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

std::int64_t steady_ms() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

}  // namespace

BusinessController::BusinessController(const ConnectorStateConfig& config,
                                       BusinessControlOptions options, IStats& stats,
                                       ILogger& logger, IBusinessActions& actions)
    : config_(config),
      options_(std::move(options)),
      stats_(stats),
      logger_(logger),
      actions_(actions) {
    if (!options_.epoch_ms) {
        options_.epoch_ms = &system_epoch_ms;
    }
    if (!options_.monotonic_ms) {
        options_.monotonic_ms = &steady_ms;
    }
    status_.control_enabled = control_enabled();
}

bool BusinessController::control_enabled() const noexcept {
    return config_.enabled && config_.control_business;
}

BusinessStatus BusinessController::status() const {
    std::lock_guard<std::mutex> guard(mutex_);
    return status_;
}

std::int64_t BusinessController::epoch_ms() const { return options_.epoch_ms(); }

std::int64_t BusinessController::monotonic_ms() const { return options_.monotonic_ms(); }

void BusinessController::initialize() {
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
        start_locked();
        return;
    }

    // 启动即 fresh C：不创建 capture，只把 spool 收尾到 stopped（不产生新段）。
    logger_.log(LogLevel::kInfo,
                "business: startup observes fresh connector C; starting with business stopped");
    stop_locked(kKafkaUnavailableReason);
}

void BusinessController::poll() {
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
            stop_locked(kKafkaUnavailableReason);
        }
        return;
    }
    if (status_.state == BusinessState::kStopped) {
        start_locked();
        return;
    }
    if (status_.state == BusinessState::kStarting &&
        monotonic_ms() >= next_retry_mono_ms_) {
        // capture open 失败后的有限频率重试（只在 fresh A 下进行）。重试计时用
        // 单调时钟，系统时间跳变不会提前/推迟重试。
        start_locked();
    }
}

void BusinessController::start_locked() {
    transition_locked(BusinessState::kStarting, CaptureRuntimeState::kStarting, std::string(),
                      std::string());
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
        next_retry_mono_ms_ = 0;
        // 恢复耗时从 stopped 动作完成时刻算起，到本次 start 动作完成为止；
        // 起点/终点都用单调时钟，since_ms 用动作完成后的 epoch 时间。
        const std::int64_t recovery_started = recovery_started_mono_ms_;
        const std::int64_t completed_mono = monotonic_ms();
        recovery_started_mono_ms_ = 0;
        transition_locked(BusinessState::kRunning, CaptureRuntimeState::kRunning, std::string(),
                          std::string());
        if (recovery_started > 0 && completed_mono >= recovery_started) {
            logger_.log(LogLevel::kInfo, "business: recovered after " +
                                             std::to_string(completed_mono - recovery_started) +
                                             " ms");
        }
        return;
    }
    note_error_locked(error.empty() ? result.message : error,
                      CaptureRuntimeState::kStopped);
    next_retry_mono_ms_ = monotonic_ms() + static_cast<std::int64_t>(options_.retry_interval_ms);
}

void BusinessController::stop_locked(const std::string& reason) {
    recovery_started_mono_ms_ = 0;
    transition_locked(BusinessState::kStopping, CaptureRuntimeState::kStopping, reason,
                      std::string());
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
    // 动作完成后再取时间：stopped.since_ms 是停止动作完成时刻，而不是发起时刻。
    transition_locked(BusinessState::kStopped, CaptureRuntimeState::kStopped, reason, message);
    recovery_started_mono_ms_ = monotonic_ms();
}

void BusinessController::transition_locked(BusinessState state, CaptureRuntimeState capture,
                                           const std::string& reason,
                                           const std::string& last_error) {
    const BusinessState previous = status_.state;
    status_.state = state;
    status_.capture_state = capture;
    status_.reason = reason;
    status_.last_error = sanitize_utf8(last_error, kMaxBusinessErrorBytes);
    // since_ms 表示“进入当前状态的时间”：starting 内的重试失败不刷新它；
    // 动作路径（running/stopped）由调用方在动作完成后调用本函数，用最新 epoch。
    if (previous != state) {
        status_.since_ms = epoch_ms();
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
