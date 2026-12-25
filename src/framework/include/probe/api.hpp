#pragma once

// HTTP/JSON API 模块契约（contract-v1.4.0）。
// 端点与报文格式见 docs/interfaces/03-http-api.md。
// P1 加法：GET /api/v1/config/effective（脱敏）、POST /api/v1/engines/zeek/check、
// 可选 Bearer 鉴权（ApiConfig::token）。

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "probe/dispatch.hpp"
#include "probe/rule.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"

namespace probe {

struct ApiConfig {
    // 仅允许回环地址；首版固定 127.0.0.1（配置加载时校验）。
    std::string host = "127.0.0.1";
    std::uint16_t port = 8787;
    std::size_t max_body_bytes = 1024 * 1024;
    // 可选 Bearer token；为空表示不启用鉴权（向后兼容）。非空时所有
    // /api/v1/* 请求都必须携带 Authorization: Bearer <token>。
    // 配置项为 api.token，可用环境变量 PROBE_API_TOKEN 覆盖；序列化时脱敏。
    std::string token;
    // 运行期字段：由框架在配置加载与 MTU/netns 解析完成后写入，供
    // GET /api/v1/config/effective 返回脱敏后的有效配置。配置文件不解析该字段。
    std::string effective_config_json;
};

// 由框架实现、API 模块调用的规则管理门面。实现内部串行化写操作。
class IRuleAdmin {
public:
    virtual ~IRuleAdmin() = default;

    // 规范化/校验输入（filter 模块实现），供 API 校验查询参数与请求体。
    virtual OpResult normalize(const RuleInput& input, Rule& out) = 0;

    virtual OpResult list(std::vector<Rule>& out) = 0;
    virtual OpResult add(const RuleInput& input, Rule& created) = 0;
    virtual OpResult update(std::int64_t id, const RuleInput& input, Rule& updated) = 0;
    virtual OpResult remove(const std::vector<std::int64_t>& ids, std::size_t& deleted) = 0;
};

class IApiServer {
public:
    virtual ~IApiServer() = default;

    // 绑定监听端口并启动服务线程。端口占用/绑定失败返回错误。
    virtual OpResult start() = 0;

    // 停止监听并 join 服务线程。幂等。
    virtual void stop() = 0;
};

std::unique_ptr<IApiServer> create_api_server(const ApiConfig& config, ILogger& logger,
                                              IRuleAdmin& rule_admin, IDispatch& dispatch,
                                              IStats& stats, std::string& error);

}  // namespace probe
