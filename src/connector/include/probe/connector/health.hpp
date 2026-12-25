#pragma once

// BFF 健康契约（v1）：GET /api/v1/health 返回单对象 JSON。
//
// 只展示系统健康：A/C 状态、Kafka 探活失败次数、输入/输出计数、backlog、丢弃分类、
// 最近错误（脱敏限长）。不展示任何安全告警内容或 payload。
// last_error 为 null 表示没有错误；PII/告警字段永远不会进入本接口。

#include <cstdint>
#include <string>

#include "probe/connector/config.hpp"
#include "probe/connector/metrics.hpp"
#include "probe/connector/status.hpp"

namespace probe {
namespace connector {

struct HealthInputs {
    const ConnectorConfig* config = nullptr;
    const ConnectorMetrics* metrics = nullptr;
    StatusSnapshot status;
    std::string last_error;
    const char* producer_kind = "mock";
    std::uint64_t uptime_ms = 0;
};

std::string build_health_json(const HealthInputs& inputs);

}  // namespace connector
}  // namespace probe
