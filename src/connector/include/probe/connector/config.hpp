#pragma once

// FEAT-04 WP5：Kafka connector 独立进程配置（v1 只验收 mock Kafka）。
//
// 配置来源：内置默认值 -> 可选 JSON 文件 -> 命令行覆盖 -> 环境变量（仅密钥/凭据）。
// Kafka SASL 密码等密钥只允许通过环境变量注入，配置文件中出现密码字段会被拒绝，
// 避免把凭据写死进仓库或镜像。

#include <cstdint>
#include <string>

#include "probe/types.hpp"

namespace probe {
namespace connector {

inline constexpr const char* kDefaultConfigPath = "/xbits/etc/connector.json";

struct ZeekInputConfig {
    // SPK-01：writer 为 client，connector 为 server，监听 SOCK_STREAM。
    std::string socket_path = "/run/probe/zeek-log.sock";
    // ACK 只用于流控/诊断（SPK-01 §4.1）：每 N 帧或每 M 毫秒回一次 0 OK。
    // 0 表示关闭对应触发条件；两者都为 0 时不发 ACK。
    std::uint32_t ack_every_frames = 64;
    std::uint32_t ack_interval_ms = 1000;
};

struct SuricataInputConfig {
    // SPK-02：Suricata eve-log filetype=unix_stream，仅 alert。
    std::string socket_path = "/run/probe/suricata-eve.sock";
    std::uint32_t max_line_bytes = 1024 * 1024;
};

struct QueueConfig {
    // 输入缓冲有界；满时显式 BACKPRESSURE/丢弃并审计，绝不反压 capture。
    std::uint32_t capacity = 8192;
};

struct RetryConfig {
    std::uint32_t max_attempts = 3;
    std::uint32_t initial_backoff_ms = 50;
    std::uint32_t max_backoff_ms = 1000;
};

struct MockKafkaConfig {
    // mock sink 目录：每个 topic 一个 <topic>.ndjson，按行记录
    // {"topic","partition","offset","key","timestamp_ms","value"}，供 fixture 消费/校验。
    std::string dir = "/xbits/data/mock-kafka";
    std::uint32_t partitions = 4;
    // mock-only 探活开关文件：内容 down/unavailable/fail 表示 Kafka 不可达；
    // 缺失或其它内容视为可用。仅用于 CI/演练，不是真实 Kafka 探活。
    std::string probe_file = "/run/probe/mock-kafka.status";
};

struct KafkaSecurityConfig {
    // v1 不接真实 Kafka；字段保留给后续阶段，当前只做启动校验与脱敏展示。
    std::string protocol = "SASL_SSL";
    std::string sasl_username;
    // 只允许经 PROBE_KAFKA_SASL_PASSWORD 注入；不写入配置文件、不输出、不落日志。
    std::string sasl_password;
    std::string tls_ca_file;
};

struct KafkaConfig {
    // v1 仅支持 "mock"；真实 Kafka producer 在后续里程碑实现。
    std::string mode = "mock";
    std::string bootstrap_servers;
    KafkaSecurityConfig security;
    MockKafkaConfig mock;
};

struct ControlConfig {
    // SPK-04 §1.1：状态文件是 C 的排序锚点；控制 UDS 与数据 UDS 分开。
    std::string state_file = "/run/probe/egress/connector-state.json";
    std::string control_socket = "/run/probe/egress/connector.ctl";
    std::uint32_t heartbeat_ms = 1000;
};

struct ProbeConfig {
    // SPK-04 §2：连续失败 6 次或 5 分钟 -> C；连续成功 3 次且稳定 30 秒 -> A。
    std::uint32_t interval_ms = 1000;
    std::uint32_t failure_threshold = 6;
    std::uint32_t failure_window_ms = 300000;
    std::uint32_t recovery_successes = 3;
    std::uint32_t recovery_stable_ms = 30000;
};

struct HealthConfig {
    // 只允许回环；0 表示不启用 HTTP 健康端点。
    std::string host = "127.0.0.1";
    std::uint16_t port = 8788;
};

struct ShutdownConfig {
    std::uint32_t drain_timeout_ms = 5000;
};

struct ConnectorConfig {
    std::string probe_id = "probe-01";
    ZeekInputConfig zeek;
    SuricataInputConfig suricata;
    QueueConfig queue;
    KafkaConfig kafka;
    RetryConfig retry;
    ControlConfig control;
    ProbeConfig probe;
    HealthConfig health;
    ShutdownConfig shutdown;
    LogLevel log_level = LogLevel::kInfo;
};

struct CliOptions {
    std::string config_path;
    std::string check_config_path;
    bool help = false;
    bool version = false;
    bool print_config = false;
    std::string log_level;
};

// 解析命令行；失败返回 false 并写入 error。
bool parse_cli(int argc, char** argv, CliOptions& options, std::string& error);

// 默认值 -> JSON 文件（默认路径不存在时生成默认文件）-> CLI -> 密钥环境变量。
// 启动路径会创建配置/套接字/状态/ mock sink 所需目录；--check-config 不产生副作用。
bool load_config(const CliOptions& options, ConnectorConfig& config, std::string& error);

// 只读校验配置文件（含密钥环境变量覆盖），不建目录、不生成文件。
bool check_config_file(const std::string& path, std::string& error);

// 序列化为 JSON；sasl_password 始终脱敏/不输出。
bool config_to_json(const ConnectorConfig& config, std::string& out, std::string& error);

std::string usage_text();

}  // namespace connector
}  // namespace probe
