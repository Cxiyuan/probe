// api 模块：HTTP/JSON 接口（契约 probe/api.hpp，端点见 docs/interfaces/03-http-api.md）。
//
// 路由自己分派：每个 HTTP 方法注册一条 ".*" 兜底路由，再在 route() 里按路径判定，
// 这样"未知路由 404 / 已知路由方法不支持 405 + Allow"由我们给出确定性行为。

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "httplib.h"
#include "nlohmann/json.hpp"
#include "probe/api.hpp"
#include "probe/dispatch.hpp"
#include "probe/rule.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"
#include "probe/version.hpp"

namespace probe {
namespace {

using Json = nlohmann::json;

constexpr const char* kJsonContentType = "application/json";
constexpr const char* kLoopbackHost = "127.0.0.1";

int http_status_for(OpStatus status) {
    switch (status) {
        case OpStatus::kOk:
            return 200;
        case OpStatus::kInvalidArgument:
            return 400;
        case OpStatus::kNotFound:
            return 404;
        case OpStatus::kConflict:
            return 409;
        case OpStatus::kLimitExceeded:
            return 409;
        case OpStatus::kStorageError:
            return 500;
        case OpStatus::kInternal:
            return 500;
    }
    return 500;
}

Json counter_to_json(const Counter& counter) {
    Json out;
    out["packets"] = counter.packets;
    out["bytes"] = counter.bytes;
    return out;
}

Json rates_to_json(const Rates& rates) {
    Json out;
    out["last_1s"] = counter_to_json(rates.last_1s);
    out["last_5s"] = counter_to_json(rates.last_5s);
    out["last_60s"] = counter_to_json(rates.last_60s);
    return out;
}

Json rule_to_json(const Rule& rule) {
    Json out;
    out["id"] = rule.id;
    out["src_ip"] = rule.src_cidr;
    out["dst_ip"] = rule.dst_cidr;
    out["dst_port"] = rule.dst_port == kAnyPort ? Json("any") : Json(rule.dst_port);
    out["proto"] = proto_name(rule.proto);
    out["created_at"] = rule.created_at;
    out["updated_at"] = rule.updated_at;
    return out;
}

Json engine_status_to_json(Engine engine, const EngineStatus& status) {
    Json item;
    item["engine"] = engine_name(engine);
    item["veth"] = status.local_veth;
    item["peer"] = status.peer_veth;
    item["state"] = engine_state_name(status.state);
    item["available"] = status.available();
    item["detail"] = status.detail;
    item["checked_at_ms"] = status.checked_at_ms;
    item["created_by_program"] = status.created_by_program;
    item["peer_up_seen"] = status.peer_up_seen;
    item["peer_in_netns"] = status.peer_in_netns;
    item["effective_mtu"] = status.effective_mtu;
    item["mtu_errors"] = status.mtu_errors;
    item["veth_status"] = veth_op_status_name(status.veth_status);
    return item;
}

// spool 指标（FEAT-02）。淘汰/丢弃按原因分开命名，不与 egress cache 的审计混用。
Json spool_to_json(const SpoolGauges& spool) {
    Json out;
    out["enabled"] = spool.enabled;
    out["running"] = spool.running;
    out["state"] = spool_state_name(spool.state);
    out["degraded"] = spool.enabled && spool_state_degraded(spool.state);
    out["frames_written"] = spool.frames_written;
    out["bytes_written"] = spool.bytes_written;
    out["queue_drops"] = spool.queue_drops;
    out["queue_drop_bytes"] = spool.queue_drop_bytes;
    out["degraded_drops"] = spool.degraded_drops;
    out["degraded_drop_bytes"] = spool.degraded_drop_bytes;
    out["write_errors"] = spool.write_errors;
    out["short_writes"] = spool.short_writes;
    out["fsync_errors"] = spool.fsync_errors;
    out["segments_completed"] = spool.segments_completed;
    out["evicted"] = Json{{"budget_segments", spool.segments_evicted_budget},
                          {"budget_bytes", spool.bytes_evicted_budget},
                          {"retention_segments", spool.segments_evicted_retention},
                          {"retention_bytes", spool.bytes_evicted_retention}};
    out["disk_low_events"] = spool.disk_low_events;
    out["disk_recovered_events"] = spool.disk_recovered_events;
    out["budget_warnings"] = spool.budget_warnings;
    out["startup"] = Json{{"partials_removed", spool.startup_partials_removed},
                          {"files_skipped", spool.startup_files_skipped}};
    out["used_bytes"] = spool.used_bytes;
    out["max_bytes"] = spool.max_bytes;
    out["watermark_bytes"] = spool.watermark_bytes;
    out["segment_bytes"] = spool.segment_bytes;
    out["retention_ms"] = spool.retention_ms;
    out["segment_count"] = spool.segment_count;
    out["current_segment_bytes"] = spool.current_segment_bytes;
    out["current_segment_started_ms"] = spool.current_segment_started_ms;
    out["oldest_segment_started_ms"] = spool.oldest_segment_started_ms;
    out["queue_depth"] = spool.queue_depth;
    out["queue_bytes"] = spool.queue_bytes;
    out["free_bytes"] = spool.free_bytes;
    out["min_free_bytes"] = spool.min_free_bytes;
    return out;
}

class ApiServer final : public IApiServer {
public:
    ApiServer(ApiConfig config, ILogger& logger, IRuleAdmin& rule_admin, IDispatch& dispatch,
              IStats& stats)
        : config_(std::move(config)),
          logger_(logger),
          rule_admin_(rule_admin),
          dispatch_(dispatch),
          stats_(stats) {}

    ~ApiServer() override {
        stop();
    }

    OpResult start() override {
        std::lock_guard<std::mutex> guard(lifecycle_mutex_);
        if (server_) {
            return OpResult::success();  // 幂等
        }
        if (config_.port == 0) {
            return OpResult::failure(OpStatus::kInvalidArgument, "api: port must not be 0");
        }
        if (config_.host != kLoopbackHost) {
            return OpResult::failure(OpStatus::kInvalidArgument,
                                     "api: host must be " + std::string(kLoopbackHost) +
                                         " (loopback only)");
        }
        if (config_.max_body_bytes == 0) {
            return OpResult::failure(OpStatus::kInvalidArgument,
                                     "api: max_body_bytes must be greater than 0");
        }

        server_ = std::make_unique<httplib::Server>();
        server_->set_payload_max_length(config_.max_body_bytes);
        install_error_handler(*server_);
        install_routes(*server_);

        const std::string host = config_.host;
        const int port = static_cast<int>(config_.port);
        listen_failed_.store(false);
        thread_ = std::thread([this, host, port] {
            if (!server_->listen(host, port)) {
                listen_failed_.store(true);
            }
        });

        // 等待监听就绪（或明确失败）。
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (std::chrono::steady_clock::now() < deadline) {
            if (server_->is_running()) {
                logger_.log(LogLevel::kInfo,
                            "api: listening on " + host + ":" + std::to_string(port));
                return OpResult::success();
            }
            if (listen_failed_.load()) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        server_->stop();
        if (thread_.joinable()) {
            thread_.join();
        }
        server_.reset();
        const std::string message = "api: cannot listen on " + host + ":" + std::to_string(port);
        logger_.log(LogLevel::kError, message);
        return OpResult::failure(OpStatus::kInternal, message);
    }

    void stop() override {
        {
            std::lock_guard<std::mutex> guard(lifecycle_mutex_);
            if (!server_) {
                return;  // 幂等
            }
            server_->stop();
        }
        if (thread_.joinable()) {
            thread_.join();
        }
        std::lock_guard<std::mutex> guard(lifecycle_mutex_);
        server_.reset();
        logger_.log(LogLevel::kDebug, "api: stopped");
    }

private:
    using Request = httplib::Request;
    using Response = httplib::Response;

    void install_error_handler(httplib::Server& server) {
        server.set_error_handler([this](const Request&, Response& res) {
            if (!res.body.empty()) {
                return httplib::Server::HandlerResponse::Handled;
            }
            const char* code = "internal_error";
            switch (res.status) {
                case 400:
                    code = "invalid_argument";
                    break;
                case 404:
                    code = "not_found";
                    break;
                case 405:
                    code = "method_not_allowed";
                    break;
                case 413:
                    code = "payload_too_large";
                    break;
                case 415:
                    code = "unsupported_media_type";
                    break;
                case 500:
                    code = "internal_error";
                    break;
                default:
                    break;
            }
            if (res.status == 413) {
                write_error(res, 413, "payload_too_large",
                            "request body exceeds the configured limit");
            } else {
                write_error(res, res.status < 400 ? 500 : res.status, code, "request failed");
            }
            return httplib::Server::HandlerResponse::Handled;
        });
    }

    void install_routes(httplib::Server& server) {
        server.Get(".*", [this](const Request& request, Response& response) {
            route("GET", request, response);
        });
        server.Post(".*", [this](const Request& request, Response& response) {
            route("POST", request, response);
        });
        server.Put(".*", [this](const Request& request, Response& response) {
            route("PUT", request, response);
        });
        server.Delete(".*", [this](const Request& request, Response& response) {
            route("DELETE", request, response);
        });
        server.Options(".*", [this](const Request& request, Response& response) {
            route("OPTIONS", request, response);
        });
        server.Patch(".*", [this](const Request& request, Response& response) {
            route("PATCH", request, response);
        });
    }

    void write_json(Response& response, int status, const Json& body) {
        response.status = status;
        response.set_content(body.dump(), kJsonContentType);
    }

    void write_error(Response& response, int status, const char* code, const std::string& message) {
        Json body;
        body["error"] = Json{{"code", code}, {"message", message}};
        write_json(response, status, body);
    }

    void method_not_allowed(Response& response, const char* allow) {
        response.set_header("Allow", allow);
        write_error(response, 405, "method_not_allowed",
                    std::string("method not allowed; allowed: ") + allow);
    }

    // 定长比较：不按长度提前返回，避免用响应时间探测 token 长度/前缀。
    static bool constant_time_equal(const std::string& left, const std::string& right) {
        constexpr std::size_t kMaxTokenLength = 512;  // validate_config 的上限
        unsigned char difference =
            static_cast<unsigned char>(left.size() == right.size() ? 0 : 1);
        for (std::size_t i = 0; i < kMaxTokenLength; ++i) {
            const unsigned char left_byte =
                i < left.size() ? static_cast<unsigned char>(left[i])
                                : static_cast<unsigned char>(0);
            const unsigned char right_byte =
                i < right.size() ? static_cast<unsigned char>(right[i])
                                 : static_cast<unsigned char>(0);
            difference |= static_cast<unsigned char>(left_byte ^ right_byte);
        }
        return difference == 0;
    }

    bool authorized(const Request& request) const {
        const std::string header = request.get_header_value("Authorization");
        constexpr std::size_t kSchemeLength = 7;  // "Bearer "
        if (header.size() <= kSchemeLength) {
            return false;
        }
        constexpr const char* kScheme = "bearer ";  // 比较时 scheme 统一小写
        for (std::size_t i = 0; i < kSchemeLength - 1; ++i) {
            char actual = header[i];
            if (actual >= 'A' && actual <= 'Z') {
                actual = static_cast<char>(actual - 'A' + 'a');
            }
            if (actual != kScheme[i]) {
                return false;
            }
        }
        if (header[kSchemeLength - 1] != ' ') {
            return false;
        }
        return constant_time_equal(header.substr(kSchemeLength), config_.token);
    }

    void route(const char* method, const Request& request, Response& response) {
        const std::string& path = request.path;
        const std::string http_method(method);

        if (!config_.token.empty() && !authorized(request)) {
            response.set_header("WWW-Authenticate", "Bearer");
            write_error(response, 401, "unauthorized", "missing or invalid bearer token");
            return;
        }

        if (path == "/api/v1/health") {
            if (http_method != "GET") {
                method_not_allowed(response, "GET");
                return;
            }
            handle_health(response);
            return;
        }
        if (path == "/api/v1/config/effective") {
            if (http_method != "GET") {
                method_not_allowed(response, "GET");
                return;
            }
            handle_effective_config(response);
            return;
        }
        if (path == "/api/v1/engines/zeek/check") {
            if (http_method != "POST") {
                method_not_allowed(response, "POST");
                return;
            }
            handle_engine_check(response);
            return;
        }
        if (path == "/api/v1/filters") {
            if (http_method == "GET") {
                handle_list(request, response);
            } else if (http_method == "POST") {
                handle_add(request, response);
            } else {
                method_not_allowed(response, "GET, POST");
            }
            return;
        }
        if (path == "/api/v1/filters/delete") {
            if (http_method != "POST") {
                method_not_allowed(response, "POST");
                return;
            }
            handle_delete_batch(request, response);
            return;
        }
        if (path == "/api/v1/engines") {
            if (http_method != "GET") {
                method_not_allowed(response, "GET");
                return;
            }
            handle_engines(response);
            return;
        }
        if (path == "/api/v1/stats") {
            if (http_method != "GET") {
                method_not_allowed(response, "GET");
                return;
            }
            handle_stats(response);
            return;
        }
        std::int64_t id = 0;
        if (match_rule_path(path, id)) {
            if (http_method == "GET") {
                handle_get_one(id, response);
            } else if (http_method == "PUT") {
                handle_update(id, request, response);
            } else if (http_method == "DELETE") {
                handle_delete_one(id, response);
            } else {
                method_not_allowed(response, "GET, PUT, DELETE");
            }
            return;
        }
        write_error(response, 404, "not_found", "unknown route: " + path);
    }

    static bool match_rule_path(const std::string& path, std::int64_t& id) {
        const std::string prefix = "/api/v1/filters/";
        if (path.size() <= prefix.size() || path.compare(0, prefix.size(), prefix) != 0) {
            return false;
        }
        const std::string tail = path.substr(prefix.size());
        if (tail.empty() || tail.size() > 18) {
            return false;
        }
        for (char ch : tail) {
            if (ch < '0' || ch > '9') {
                return false;
            }
        }
        id = std::stoll(tail);
        return true;
    }

    // A67：媒体类型必须精确匹配，`application/jsonx` 不是 JSON。
    // 允许大小写差异、首尾空白与 `;` 之后的参数（charset 等）。
    static bool content_type_is_json(const Request& request) {
        std::string type = request.get_header_value("Content-Type");
        std::size_t begin = 0;
        std::size_t end = type.size();
        while (begin < end && (type[begin] == ' ' || type[begin] == '\t')) {
            ++begin;
        }
        while (end > begin && (type[end - 1] == ' ' || type[end - 1] == '\t')) {
            --end;
        }
        type = type.substr(begin, end - begin);
        for (char& ch : type) {
            if (ch >= 'A' && ch <= 'Z') {
                ch = static_cast<char>(ch - 'A' + 'a');
            }
        }
        if (type == kJsonContentType) {
            return true;
        }
        const std::string with_parameters = std::string(kJsonContentType) + ";";
        return type.compare(0, with_parameters.size(), with_parameters) == 0;
    }

    bool require_json_body(const Request& request, Response& response) {
        if (!content_type_is_json(request)) {
            write_error(response, 415, "unsupported_media_type",
                        "Content-Type must be application/json");
            return false;
        }
        if (request.body.size() > config_.max_body_bytes) {
            write_error(response, 413, "payload_too_large", "request body too large");
            return false;
        }
        return true;
    }

    static bool parse_rule_input(const std::string& body, RuleInput& out, std::string& error) {
        Json document;
        try {
            document = Json::parse(body);
        } catch (const std::exception&) {
            error = "request body is not valid JSON";
            return false;
        }
        if (!document.is_object()) {
            error = "request body must be a JSON object";
            return false;
        }
        const char* allowed[] = {"src_ip", "dst_ip", "dst_port", "proto"};
        for (auto iterator = document.begin(); iterator != document.end(); ++iterator) {
            bool known = false;
            for (const char* key : allowed) {
                if (iterator.key() == key) {
                    known = true;
                    break;
                }
            }
            if (!known) {
                error = "unknown field: " + iterator.key();
                return false;
            }
        }
        for (const char* key : allowed) {
            if (!document.contains(key)) {
                error = std::string("missing field: ") + key;
                return false;
            }
        }
        if (!document["src_ip"].is_string() || !document["dst_ip"].is_string() ||
            !document["proto"].is_string()) {
            error = "src_ip, dst_ip and proto must be strings";
            return false;
        }
        const Json& port = document["dst_port"];
        if (port.is_number_integer()) {
            out.dst_port = std::to_string(port.get<long long>());
        } else if (port.is_string()) {
            out.dst_port = port.get<std::string>();
        } else {
            error = "dst_port must be an integer or \"any\"";
            return false;
        }
        out.src_ip = document["src_ip"].get<std::string>();
        out.dst_ip = document["dst_ip"].get<std::string>();
        out.proto = document["proto"].get<std::string>();
        return true;
    }

    void failure_response(Response& response, const OpResult& result) {
        Json body;
        body["error"] = Json{{"code", op_status_name(result.status)}, {"message", result.message}};
        write_json(response, http_status_for(result.status), body);
    }

    void handle_health(Response& response) {
        const StatsSnapshot snapshot = stats_.snapshot();
        Json body;
        body["status"] = "ok";
        body["version"] = PROBE_VERSION;
        body["contract"] = kContractVersion;
        body["uptime_ms"] = snapshot.uptime_ms;
        // spool 降级不影响 capture 可用性，单独暴露状态供运维/健康聚合使用。
        body["spool"] = Json{
            {"state", spool_state_name(snapshot.spool.state)},
            {"degraded", snapshot.spool.enabled && spool_state_degraded(snapshot.spool.state)}};
        write_json(response, 200, body);
    }

    // 单字段规范化：其它元素填 any，只取该字段的规范值用于比较。
    bool canonical_field(Response& response, const char* field, const std::string& value,
                         Rule& out) {
        RuleInput input;
        input.src_ip = "any";
        input.dst_ip = "any";
        input.dst_port = "any";
        input.proto = "any";
        if (std::string(field) == "src_ip") {
            input.src_ip = value;
        } else if (std::string(field) == "dst_ip") {
            input.dst_ip = value;
        } else if (std::string(field) == "dst_port") {
            input.dst_port = value;
        } else {
            input.proto = value;
        }
        const OpResult result = rule_admin_.normalize(input, out);
        if (!result.ok()) {
            failure_response(response, result);
            return false;
        }
        return true;
    }

    void handle_list(const Request& request, Response& response) {
        std::vector<Rule> rules;
        const OpResult listed = rule_admin_.list(rules);
        if (!listed.ok()) {
            failure_response(response, listed);
            return;
        }

        bool filter_by_id = false;
        std::int64_t wanted_id = 0;
        if (request.has_param("id")) {
            const std::string text = request.get_param_value("id");
            if (text.empty() || text.size() > 18) {
                write_error(response, 400, "invalid_argument", "id must be an integer");
                return;
            }
            for (char ch : text) {
                if (ch < '0' || ch > '9') {
                    write_error(response, 400, "invalid_argument", "id must be an integer");
                    return;
                }
            }
            wanted_id = std::stoll(text);
            filter_by_id = true;
        }

        struct ExtraFilter {
            const char* field;
            Rule canonical;
            bool active;
        };
        const char* extra_fields[] = {"src_ip", "dst_ip", "dst_port", "proto"};
        std::vector<ExtraFilter> extras;
        for (const char* field : extra_fields) {
            if (!request.has_param(field)) {
                continue;
            }
            Rule canonical;
            if (!canonical_field(response, field, request.get_param_value(field), canonical)) {
                return;
            }
            extras.push_back(ExtraFilter{field, canonical, true});
        }

        Json array = Json::array();
        std::size_t count = 0;
        for (const Rule& rule : rules) {
            if (filter_by_id && rule.id != wanted_id) {
                continue;
            }
            bool matches = true;
            for (const ExtraFilter& extra : extras) {
                const std::string field(extra.field);
                if (field == "src_ip" && rule.src_cidr != extra.canonical.src_cidr) {
                    matches = false;
                } else if (field == "dst_ip" && rule.dst_cidr != extra.canonical.dst_cidr) {
                    matches = false;
                } else if (field == "dst_port" && rule.dst_port != extra.canonical.dst_port) {
                    matches = false;
                } else if (field == "proto" && rule.proto != extra.canonical.proto) {
                    matches = false;
                }
                if (!matches) {
                    break;
                }
            }
            if (!matches) {
                continue;
            }
            array.push_back(rule_to_json(rule));
            ++count;
        }
        Json body;
        body["rules"] = array;
        body["count"] = count;
        write_json(response, 200, body);
    }

    void handle_get_one(std::int64_t id, Response& response) {
        std::vector<Rule> rules;
        const OpResult listed = rule_admin_.list(rules);
        if (!listed.ok()) {
            failure_response(response, listed);
            return;
        }
        for (const Rule& rule : rules) {
            if (rule.id == id) {
                Json body;
                body["rule"] = rule_to_json(rule);
                write_json(response, 200, body);
                return;
            }
        }
        write_error(response, 404, "not_found",
                    "rule id " + std::to_string(id) + " does not exist");
    }

    void handle_add(const Request& request, Response& response) {
        if (!require_json_body(request, response)) {
            return;
        }
        RuleInput input;
        std::string error;
        if (!parse_rule_input(request.body, input, error)) {
            write_error(response, 400, "invalid_argument", error);
            return;
        }
        Rule created;
        const OpResult result = rule_admin_.add(input, created);
        if (!result.ok()) {
            failure_response(response, result);
            return;
        }
        Json body;
        body["rule"] = rule_to_json(created);
        write_json(response, 201, body);
    }

    void handle_update(std::int64_t id, const Request& request, Response& response) {
        if (!require_json_body(request, response)) {
            return;
        }
        RuleInput input;
        std::string error;
        if (!parse_rule_input(request.body, input, error)) {
            write_error(response, 400, "invalid_argument", error);
            return;
        }
        Rule updated;
        const OpResult result = rule_admin_.update(id, input, updated);
        if (!result.ok()) {
            failure_response(response, result);
            return;
        }
        Json body;
        body["rule"] = rule_to_json(updated);
        write_json(response, 200, body);
    }

    void handle_delete_one(std::int64_t id, Response& response) {
        std::size_t deleted = 0;
        const OpResult result = rule_admin_.remove({id}, deleted);
        if (!result.ok()) {
            failure_response(response, result);
            return;
        }
        if (deleted == 0) {
            write_error(response, 404, "not_found",
                        "rule id " + std::to_string(id) + " does not exist");
            return;
        }
        Json body;
        body["deleted"] = deleted;
        write_json(response, 200, body);
    }

    void handle_delete_batch(const Request& request, Response& response) {
        if (!require_json_body(request, response)) {
            return;
        }
        Json document;
        try {
            document = Json::parse(request.body);
        } catch (const std::exception&) {
            write_error(response, 400, "invalid_argument", "request body is not valid JSON");
            return;
        }
        if (!document.is_object() || !document.contains("ids") || !document["ids"].is_array()) {
            write_error(response, 400, "invalid_argument", "ids must be a non-empty array of integers");
            return;
        }
        std::vector<std::int64_t> ids;
        for (const Json& item : document["ids"]) {
            if (!item.is_number_integer()) {
                write_error(response, 400, "invalid_argument", "ids must contain integers only");
                return;
            }
            ids.push_back(item.get<long long>());
        }
        if (ids.empty()) {
            write_error(response, 400, "invalid_argument", "ids must not be empty");
            return;
        }
        std::size_t deleted = 0;
        const OpResult result = rule_admin_.remove(ids, deleted);
        if (!result.ok()) {
            failure_response(response, result);
            return;
        }
        Json body;
        body["deleted"] = deleted;
        write_json(response, 200, body);
    }

    void handle_effective_config(Response& response) {
        if (config_.effective_config_json.empty()) {
            write_error(response, 503, "not_ready", "effective config is not available");
            return;
        }
        Json document;
        try {
            document = Json::parse(config_.effective_config_json);
        } catch (const std::exception&) {
            write_error(response, 500, "internal_error", "effective config is not valid JSON");
            return;
        }
        Json body;
        body["config"] = std::move(document);
        body["redacted"] = true;
        body["auth_enabled"] = !config_.token.empty();
        write_json(response, 200, body);
    }

    void handle_engine_check(Response& response) {
        try {
            dispatch_.check_once();
        } catch (const std::exception& ex) {
            write_error(response, 500, "internal_error",
                        std::string("engine check failed: ") + ex.what());
            return;
        }
        const EngineStatus status = dispatch_.status(Engine::kZeek);
        Json body;
        body["checked_at_ms"] = status.checked_at_ms;
        body["engines"] = Json::array({engine_status_to_json(Engine::kZeek, status)});
        write_json(response, 200, body);
    }

    void handle_engines(Response& response) {
        Json engines = Json::array();
        std::int64_t earliest = 0;
        const Engine order[] = {Engine::kZeek};
        for (const Engine engine : order) {
            const EngineStatus status = dispatch_.status(engine);
            engines.push_back(engine_status_to_json(engine, status));
            if (status.checked_at_ms != 0 &&
                (earliest == 0 || status.checked_at_ms < earliest)) {
                earliest = status.checked_at_ms;
            }
        }
        Json body;
        body["checked_at_ms"] = earliest;
        body["engines"] = engines;
        write_json(response, 200, body);
    }

    void handle_stats(Response& response) {
        const StatsSnapshot snapshot = stats_.snapshot();
        Json body;
        body["uptime_ms"] = snapshot.uptime_ms;
        body["captured"] = counter_to_json(snapshot.captured);
        body["matched"] = counter_to_json(snapshot.matched);
        body["filtered_out"] = counter_to_json(snapshot.filtered_out);
        body["accepted"] = counter_to_json(snapshot.accepted);
        body["queue_drops"] = counter_to_json(snapshot.queue_drops);
        body["all_down_drops"] = counter_to_json(snapshot.all_down_drops);
        body["rates"] = Json{{"captured", rates_to_json(snapshot.captured_rates)}};
        Json engines = Json::array();
        const Engine order[] = {Engine::kZeek};
        for (const Engine engine : order) {
            const EngineCounters& counters = snapshot.engines[engine_index(engine)];
            Json item;
            item["engine"] = engine_name(engine);
            item["sent"] = counter_to_json(counters.sent);
            item["send_errors"] = counter_to_json(counters.send_errors);
            item["mtu_errors"] = counter_to_json(counters.mtu_errors);
            item["unavailable_drops"] = counter_to_json(counters.unavailable_drops);
            item["rates"] = rates_to_json(counters.sent_rates);
            engines.push_back(item);
        }
        body["engines"] = engines;
        const FlowCounters& flow = snapshot.flow;
        Json flow_body;
        flow_body["new_flows"] = flow.new_flows;
        flow_body["hits"] = flow.hits;
        flow_body["denied"] = flow.denied;
        flow_body["deny_cache_hits"] = flow.deny_cache_hits;
        flow_body["deny_cache_evictions"] = flow.deny_cache_evictions;
        flow_body["timeouts"] = flow.timeouts;
        flow_body["evictions"] = flow.evictions;
        flow_body["capacity_drops"] = flow.capacity_drops;
        flow_body["internal_errors"] = flow.internal_errors;
        flow_body["no_snapshot"] = flow.no_snapshot;
        flow_body["dispatch_errors"] = flow.dispatch_errors;
        flow_body["malformed_frames"] = flow.malformed_frames;
        flow_body["fragments"] = Json{{"buffered", flow.fragments_buffered},
                                      {"released", flow.fragments_released},
                                      {"dropped", flow.fragments_dropped},
                                      {"overflows", flow.fragment_overflows},
                                      {"timeouts", flow.fragment_timeouts}};
        flow_body["active_flows"] = flow.active_flows;
        flow_body["deny_cache_entries"] = flow.deny_cache_entries;
        flow_body["buffered_fragments"] = flow.buffered_fragments;
        flow_body["buffered_fragment_bytes"] = flow.buffered_fragment_bytes;
        body["flow"] = flow_body;
        body["spool"] = spool_to_json(snapshot.spool);
        write_json(response, 200, body);
    }

    ApiConfig config_;
    ILogger& logger_;
    IRuleAdmin& rule_admin_;
    IDispatch& dispatch_;
    IStats& stats_;

    std::mutex lifecycle_mutex_;
    std::unique_ptr<httplib::Server> server_;
    std::thread thread_;
    std::atomic<bool> listen_failed_{false};
};

}  // namespace

std::unique_ptr<IApiServer> create_api_server(const ApiConfig& config, ILogger& logger,
                                              IRuleAdmin& rule_admin, IDispatch& dispatch,
                                              IStats& stats, std::string& error) {
    (void)error;  // 构造不会失败；校验在 start() 完成。
    return std::make_unique<ApiServer>(config, logger, rule_admin, dispatch, stats);
}

}  // namespace probe
