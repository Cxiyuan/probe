#pragma once

// probe-connector 独立进程（FEAT-04 WP5）。
//
// 输入：SPK-01 Zeek writer UDS（connector 为 server）+ SPK-02 Suricata EVE unix_stream。
// 输出：Kafka producer 抽象；v1 只接 mock Kafka（NDJSON sink，可按 topic 消费）。
// 失败：仅由 Kafka metadata/admin 探活驱动 A/C；C 期间不缓存，数据面逐帧回
// KAFKA_UNAVAILABLE；优雅停机发 CONNECTOR_STOPPING（B）。connector 自身崩溃时
// writer 连接拒绝/断开 -> writer 按 B 写有界缓存（本进程不参与）。
//
// 运行 owner=ops；不要求 root，密钥只从环境变量注入。

#include <memory>
#include <string>

#include "probe/connector/config.hpp"

namespace probe {
namespace connector {

class ConnectorApp {
public:
    explicit ConnectorApp(ConnectorConfig config);
    ~ConnectorApp();

    ConnectorApp(const ConnectorApp&) = delete;
    ConnectorApp& operator=(const ConnectorApp&) = delete;

    // 绑定 UDS/健康端口并启动全部线程。失败返回 false 并写入 error（调用方退出码 2）。
    bool initialize(std::string& error);

    // 幂等优雅停机：按序发 CONNECTOR_STOPPING、停止输入、排空有界队列、关闭控制面。
    void shutdown();

    // initialize + 等待 SIGINT/SIGTERM + shutdown。作为独立进程入口使用。
    int run();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace connector
}  // namespace probe
