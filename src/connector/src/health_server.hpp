#pragma once

// 健康 HTTP 端点（回环 only）。GET /api/v1/health 返回 build_health_json()。
// GET /healthz 返回 200 "ok\n" 作为 liveness。不提供任何控制/告警内容接口。

#include <functional>
#include <memory>
#include <string>

#include "probe/connector/config.hpp"
#include "probe/types.hpp"

namespace probe {
namespace connector {
namespace internal {

class HealthServer {
public:
    HealthServer(HealthConfig config, std::function<std::string()> json_provider,
                 ILogger& logger);
    ~HealthServer();

    HealthServer(const HealthServer&) = delete;
    HealthServer& operator=(const HealthServer&) = delete;

    bool start(std::string& error);
    void stop();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace internal
}  // namespace connector
}  // namespace probe
