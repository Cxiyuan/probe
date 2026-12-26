#pragma once

// connector 控制状态（A/C）共享观测（FEAT-06a 观测语义，FEAT-06b 抽取为共享实现）。
//
// connector 每约 1s 原子写一行 JSON：
//   {"state":"A|C","epoch":7,"pid":12345,"boot_id":"...",
//    "updated_monotonic_ms":123456,"reason":"..."}
// API（health/stats）与业务控制器共用本文件的读取/校验/安全逻辑：只接受普通文件、
// 上限 8 KiB、raw NUL 与非法 UTF-8 整份拒绝、嵌套深度护栏、stale/boot_id 判定。
// 任何读取错误都返回降级观测，不抛异常、不阻塞调用方。

#include <cstdint>
#include <string>

#include "probe/types.hpp"

namespace probe {

// 顶层配置段 connector_state（health/stats 观测与业务停/恢复的控制来源）。
struct ConnectorStateConfig {
    // false 时不读取状态文件；健康报 unknown，业务控制不动作。
    bool enabled = true;
    // connector 状态文件（单行 JSON）。默认与 connector 的 control.state_file 一致。
    std::string state_file = "/run/probe/egress/connector-state.json";
    // 超过该时长未更新即判定 stale；旧 A/C 不得继续当作当前状态。
    std::uint32_t stale_ms = 5000;
    // FEAT-06b：fresh C 停业务、fresh A 恢复业务。false 时只观测/展示，不动作。
    bool control_business = true;
};

inline constexpr std::uint32_t kMinConnectorStateStaleMs = 100;
inline constexpr std::uint32_t kMaxConnectorStateStaleMs = 3600000;

struct ConnectorObservation {
    // 字段顺序按 clang-analyzer-optin.performance.Padding 的最优布局排列
    // （大字段/字符串在前，bool/enum 聚在尾部），避免结构体填充。
    std::uint64_t epoch = 0;
    std::int64_t pid = 0;
    std::int64_t updated_at_ms = 0;
    std::int64_t age_ms = 0;
    std::string state = "unknown";  // A / C / unknown / unavailable
    std::string reason;
    std::string last_state;  // 文件里报告过的 A/C（即使已 stale/不可信）
    std::string detail;
    std::string audit;
    bool enabled = false;
    bool stale = true;
    bool has_epoch = false;
    bool has_pid = false;
    bool has_updated_at = false;
    bool has_age = false;
    bool has_reason = false;
    LogLevel audit_level = LogLevel::kDebug;
};

// 只读观测一次；文件缺失/非法/过期/禁用一律降级为 unknown/unavailable + stale。
ConnectorObservation observe_connector_state(const ConnectorStateConfig& config);

// 只有“新鲜可信”的 A/C 才允许驱动动作（停业务/恢复业务、派生 kafka 状态）。
inline bool connector_observation_fresh(const ConnectorObservation& observation) {
    return !observation.stale &&
           (observation.state == "A" || observation.state == "C");
}

}  // namespace probe
