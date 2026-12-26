#pragma once

// 业务控制器（FEAT-06b）：把 connector 控制状态（A/C）的新鲜观测转换为 probe
// 业务面的停/恢复动作。
//
// 状态机：running <-> stopping -> stopped -> starting -> running
//  - 只有 fresh C + 控制启用才会停业务；只有 fresh A 才会恢复业务；
//  - unknown/unavailable/stale 一律不动作（部署可能没有 connector，文件缺失
//    不得误停业务）；stopped 遇到 unknown/stale 保持 stopped；
//  - connector_state.control_business=false（或 connector_state.enabled=false）
//    时只观测/展示，不执行任何停/恢复动作；
//  - 阈值的判定属于 connector（连续失败/恢复成功次数 + 稳定窗口）；probe 不复制
//    第二套阈值/去抖，只消费状态文件的 A/C。
//
// 动作由 App 通过 IBusinessActions 注入（真正停止/join capture、close、停 spool、
// 重启 spool、重建 capture 线程）。控制器本身不直接触碰模块，便于单测。

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>

#include "probe/connector_state.hpp"
#include "probe/types.hpp"

namespace probe {

class IStats;

enum class BusinessState : std::uint8_t {
    kRunning = 0,   // capture/spool 正常（业务运行）
    kStopping = 1,  // 正在停 capture/spool
    kStopped = 2,   // 业务停止（fresh C 触发，或启动即 C）
    kStarting = 3,  // 正在恢复（fresh A 触发；capture open 失败会停留在此并重试）
};

inline const char* business_state_name(BusinessState state) noexcept {
    switch (state) {
        case BusinessState::kRunning:
            return "running";
        case BusinessState::kStopping:
            return "stopping";
        case BusinessState::kStopped:
            return "stopped";
        case BusinessState::kStarting:
            return "starting";
    }
    return "unknown";
}

// capture 线程的真实状态（由控制器在动作前后发布，App 的动作实现保证一致）。
enum class CaptureRuntimeState : std::uint8_t {
    kStarting = 0,
    kRunning = 1,
    kStopping = 2,
    kStopped = 3,
};

inline const char* capture_runtime_state_name(CaptureRuntimeState state) noexcept {
    switch (state) {
        case CaptureRuntimeState::kStarting:
            return "starting";
        case CaptureRuntimeState::kRunning:
            return "running";
        case CaptureRuntimeState::kStopping:
            return "stopping";
        case CaptureRuntimeState::kStopped:
            return "stopped";
    }
    return "unknown";
}

// health/stats 共用的 business 对象；last_error/reason 为空表示 JSON null。
struct BusinessStatus {
    std::string last_error;  // 最近一次停/恢复失败原因（脱敏，<= 512 B）；空 = 无
    std::string reason;      // 空或 "kafka_unavailable"
    std::int64_t since_ms = 0;  // 当前状态进入时间（Unix epoch ms）
    BusinessState state = BusinessState::kStopped;
    CaptureRuntimeState capture_state = CaptureRuntimeState::kStopped;
    bool control_enabled = false;
};

class IBusinessActions {
public:
    virtual ~IBusinessActions() = default;

    // 停止业务：停止并 join capture 线程、close、spool stop（finalize 当前段）。
    // 幂等；任何状态下都必须能安全调用（启动即 C 时 capture 尚未创建）。
    virtual OpResult stop_business(std::string& error) = 0;

    // 恢复业务：spool start（失败不阻断 capture）、重建 capture 并 open/run。
    // capture open 失败返回错误，由控制器按 retry_interval_ms 重试。
    virtual OpResult start_business(std::string& error) = 0;
};

struct BusinessControlOptions {
    // App 轮询状态文件的周期（无配置键；500 ms 对 connector 1 Hz 心跳足够）。
    std::uint32_t poll_interval_ms = 500;
    // capture open 失败后的重试间隔，避免忙循环。
    std::uint32_t retry_interval_ms = 5000;
    // 时间源（不是配置项，供测试注入；为空时用系统时钟）：
    //  - epoch_ms：Unix epoch 毫秒，用于 since_ms 与日志；
    //  - monotonic_ms：单调毫秒，用于重试计时与恢复耗时（不受 NTP 调时影响）。
    std::function<std::int64_t()> epoch_ms;
    std::function<std::int64_t()> monotonic_ms;
};

class BusinessController {
public:
    BusinessController(const ConnectorStateConfig& config, BusinessControlOptions options,
                       IStats& stats, ILogger& logger, IBusinessActions& actions);
    BusinessController(const BusinessController&) = delete;
    BusinessController& operator=(const BusinessController&) = delete;

    // 启动时读取一次状态并决定初始状态：fresh C + 控制启用 → 以 stopped 启动
    // （不建 capture，只把 spool 收尾到 stopped）；否则正常启动业务。
    void initialize();

    // 轮询一次：读取状态文件并驱动状态机。只有 fresh A/C 才动作。
    void poll();

    BusinessStatus status() const;

    // connector_state.enabled && connector_state.control_business。
    bool control_enabled() const noexcept;

    std::uint32_t poll_interval_ms() const noexcept { return options_.poll_interval_ms; }

private:
    void start_locked();
    void stop_locked(const std::string& reason);
    void transition_locked(BusinessState state, CaptureRuntimeState capture,
                           const std::string& reason, const std::string& last_error);
    void note_error_locked(const std::string& message, CaptureRuntimeState capture);
    void publish_locked();
    std::int64_t epoch_ms() const;
    std::int64_t monotonic_ms() const;

    ConnectorStateConfig config_;
    BusinessControlOptions options_;
    IStats& stats_;
    ILogger& logger_;
    IBusinessActions& actions_;

    mutable std::mutex mutex_;
    BusinessStatus status_;
    // stopped 动作完成（进入 stopped）的单调时间；跨越 starting 内的多次 open
    // 重试，成功时用于记录恢复耗时。0 表示没有可计量的 stopped 起点。
    std::int64_t recovery_started_mono_ms_ = 0;
    // 下一次 open 重试的单调时间点（不受系统时间调整影响）。
    std::int64_t next_retry_mono_ms_ = 0;
};

}  // namespace probe
