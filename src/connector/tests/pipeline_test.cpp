// FEAT-04 WP5 端到端组件测试：
//   mock writer（SPK-01 帧） + EVE NDJSON -> ConnectorApp -> mock Kafka NDJSON sink。
// 覆盖 A 正常投递、C/KAFKA_UNAVAILABLE、恢复、优雅停机 STOPPING、重启。
// 不依赖外部 Kafka/docker；全部使用临时目录与回环端口。

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "probe/connector/app.hpp"
#include "probe/connector/config.hpp"
#include "probe/connector/envelope.hpp"
#include "probe/connector/frames.hpp"
#include "probe/connector/time_util.hpp"
#include "test_support.hpp"

namespace {

using nlohmann::json;
using probe::connector::ConnectorApp;
using probe::connector::ConnectorConfig;
using probe::connector::ErrorCode;
using probe::connector::ReadStatus;
using probe::connector::ResponseFrame;

constexpr std::int64_t kObservedMs = 1798202096789;

std::uint16_t pick_free_port() {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        ::close(fd);
        return 0;
    }
    socklen_t length = sizeof(address);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
        ::close(fd);
        return 0;
    }
    ::close(fd);
    return ntohs(address.sin_port);
}

int connect_unix(const std::string& path) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline) {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd >= 0) {
            sockaddr_un address{};
            address.sun_family = AF_UNIX;
            if (path.size() < sizeof(address.sun_path)) {
                std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
                if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0) {
                    timeval timeout{};
                    timeout.tv_sec = 0;
                    timeout.tv_usec = 500 * 1000;
                    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                                       sizeof(timeout));
                    return fd;
                }
            }
            ::close(fd);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return -1;
}

bool send_text(int fd, const std::string& text) {
    std::size_t offset = 0;
    while (offset < text.size()) {
        const ssize_t sent =
            ::send(fd, text.data() + offset, text.size() - offset, MSG_NOSIGNAL);
        if (sent > 0) {
            offset += static_cast<std::size_t>(sent);
            continue;
        }
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

bool read_response(int fd, ResponseFrame& frame) {
    std::string message;
    return probe::connector::read_response_frame(
               fd, probe::connector::kMaxResponseFrameBytes, frame, message) ==
           ReadStatus::kOk;
}

// 丢弃已到达的应答，返回被丢弃条数；无数据时在读超时后返回。
int drain_responses(int fd) {
    int count = 0;
    for (;;) {
        ResponseFrame frame;
        if (!read_response(fd, frame)) {
            return count;
        }
        ++count;
    }
}

bool read_until_seq(int fd, std::uint64_t seq, ResponseFrame& out) {
    for (int attempt = 0; attempt < 4; ++attempt) {
        ResponseFrame frame;
        if (!read_response(fd, frame)) {
            return false;
        }
        if (frame.seq == seq) {
            out = frame;
            return true;
        }
    }
    return false;
}

// SPK-01 §4.1：BACKPRESSURE 后 writer 允许以同一 seq 重发。
// A 刚发布、accepting 尚未打开的极短窗口会回 BACKPRESSURE，fixture 按 writer 行为重试。
bool send_expect_ack(int fd, std::uint64_t seq, const std::string& stream,
                     const std::string& payload, ResponseFrame& out, std::string& error) {
    for (int attempt = 0; attempt < 50; ++attempt) {
        if (!probe::connector::send_request_frame(fd, seq, stream, payload, error)) {
            return false;
        }
        if (!read_until_seq(fd, seq, out)) {
            return false;
        }
        if (out.type == probe::connector::kFrameTypeError &&
            out.code == ErrorCode::kBackpressure) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }
        return true;
    }
    return false;
}

std::string state_now(const std::string& path) {
    const std::string text = connector_test::read_text_file(path);
    if (text.empty()) {
        return {};
    }
    const json parsed = json::parse(text, nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object()) {
        return {};
    }
    return parsed.value("state", std::string());
}

bool wait_state(const std::string& path, const std::string& expected,
                std::chrono::milliseconds timeout) {
    return connector_test::wait_until(
        [&path, &expected]() { return state_now(path) == expected; }, timeout);
}

std::vector<json> read_records(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    std::vector<json> records;
    std::string line;
    while (std::getline(input, line)) {
        if (line.empty()) {
            continue;
        }
        json parsed = json::parse(line, nullptr, false);
        if (!parsed.is_discarded() && parsed.is_object()) {
            records.push_back(std::move(parsed));
        }
    }
    return records;
}

std::size_t count_records(const std::string& path) {
    return read_records(path).size();
}

ConnectorConfig make_config(const std::string& dir) {
    ConnectorConfig config;
    config.probe_id = "probe-test";
    config.zeek.socket_path = dir + "/zeek.sock";
    config.zeek.ack_every_frames = 1;
    config.zeek.ack_interval_ms = 0;
    config.suricata.socket_path = dir + "/suricata.sock";
    config.queue.capacity = 64;
    config.kafka.mode = "mock";
    config.kafka.mock.dir = dir + "/mock";
    config.kafka.mock.partitions = 2;
    config.kafka.mock.probe_file = dir + "/mock.status";
    config.retry.max_attempts = 2;
    config.retry.initial_backoff_ms = 5;
    config.retry.max_backoff_ms = 20;
    config.control.state_file = dir + "/state.json";
    config.control.control_socket = dir + "/control.sock";
    config.control.heartbeat_ms = 100;
    config.probe.interval_ms = 50;
    config.probe.failure_threshold = 2;
    config.probe.failure_window_ms = 300000;
    config.probe.recovery_successes = 2;
    config.probe.recovery_stable_ms = 0;
    config.health.port = 0;
    config.shutdown.drain_timeout_ms = 1000;
    config.log_level = probe::LogLevel::kError;
    return config;
}

json fetch_health(const std::string& host, std::uint16_t port) {
    httplib::Client client(host, port);
    const auto response = client.Get("/api/v1/health");
    if (!response) {
        return json();
    }
    json body = json::parse(response->body, nullptr, false);
    if (body.is_discarded()) {
        return json();
    }
    return body;
}

void test_health_endpoint(const std::string& host, std::uint16_t port) {
    if (port == 0) {
        CT_CHECK_TRUE(false);
        return;
    }
    httplib::Client client(host, port);
    const auto health = client.Get("/api/v1/health");
    CT_CHECK_TRUE(static_cast<bool>(health));
    if (!health) {
        return;
    }
    CT_CHECK_EQ(health->status, 200);
    const json body = json::parse(health->body, nullptr, false);
    CT_CHECK_FALSE(body.is_discarded());
    if (body.is_discarded() || !body.is_object()) {
        return;
    }
    CT_CHECK_EQ(body.value("state", std::string()), std::string("A"));
    CT_CHECK_TRUE(body.contains("queue"));
    CT_CHECK_TRUE(!body.contains("payload"));
    CT_CHECK_TRUE(body["last_error"].is_null());

    const auto liveness = client.Get("/healthz");
    CT_CHECK_TRUE(static_cast<bool>(liveness));
    if (liveness) {
        CT_CHECK_EQ(liveness->status, 200);
        CT_CHECK_EQ(liveness->body, std::string("ok\n"));
    }
}

void run_first_instance(const ConnectorConfig& config) {
    const std::string zeek_sink = config.kafka.mock.dir + "/probe.zeek.v1.ndjson";
    const std::string eve_sink =
        config.kafka.mock.dir + "/probe.suricata.alert.v1.ndjson";
    const std::string mock_status = config.kafka.mock.probe_file;

    ConnectorApp app(config);
    std::string error;
    CT_CHECK_TRUE(app.initialize(error));
    if (!error.empty()) {
        std::printf("initialize error: %s\n", error.c_str());
        return;
    }
    CT_CHECK_TRUE(wait_state(config.control.state_file, "A", std::chrono::seconds(5)));

    if (config.health.port != 0) {
        test_health_endpoint(config.health.host, config.health.port);
    }

    const int zeek_fd = connect_unix(config.zeek.socket_path);
    CT_CHECK_TRUE(zeek_fd >= 0);
    if (zeek_fd < 0) {
        app.shutdown();
        return;
    }

    // 1) conn 记录：community_id 作为分区键，raw fallback envelope。
    const json conn = {{"ts", 1798202096.789},
                       {"uid", "C1"},
                       {"community_id", "1:abc"},
                       {"id.orig_h", "10.0.0.1"}};
    ResponseFrame response;
    CT_CHECK_TRUE(send_expect_ack(zeek_fd, 1, "conn", conn.dump(), response, error));
    CT_CHECK_EQ(response.type, probe::connector::kFrameTypeAck);
    CT_CHECK_EQ(static_cast<int>(response.code), static_cast<int>(ErrorCode::kOk));
    CT_CHECK_TRUE(connector_test::wait_until(
        [&zeek_sink]() { return count_records(zeek_sink) >= 1; },
        std::chrono::seconds(3)));
    {
        const std::vector<json> records = read_records(zeek_sink);
        CT_CHECK_TRUE(records.size() >= 1);
        if (!records.empty()) {
            const json& wrapper = records[0];
            CT_CHECK_EQ(wrapper.value("topic", std::string()),
                        std::string(probe::connector::kZeekTopic));
            CT_CHECK_EQ(wrapper.value("key", std::string()), std::string("1:abc"));
            CT_CHECK_TRUE(wrapper.contains("partition"));
            CT_CHECK_TRUE(wrapper.contains("offset"));
            CT_CHECK_TRUE(wrapper.contains("timestamp_ms"));
            const json& envelope = wrapper["value"];
            CT_CHECK_EQ(envelope.value("probe_id", std::string()), std::string("probe-test"));
            CT_CHECK_EQ(envelope.value("source", std::string()), std::string("zeek"));
            CT_CHECK_EQ(envelope.value("event_type", std::string()), std::string("zeek.conn"));
            CT_CHECK_EQ(envelope.value("observed_at", std::string()),
                        probe::connector::format_rfc3339_ms(kObservedMs));
            CT_CHECK_TRUE(envelope["payload"].is_null());
            CT_CHECK_EQ(envelope["raw"].value("uid", std::string()), std::string("C1"));
        }
    }

    // 2) 无 community_id：分区键回退 probe_id:event_id。
    const json http = {{"ts", 1798202097.5}, {"uid", "C2"}, {"host", "example.com"}};
    CT_CHECK_TRUE(send_expect_ack(zeek_fd, 2, "http", http.dump(), response, error));
    CT_CHECK_EQ(static_cast<int>(response.code), static_cast<int>(ErrorCode::kOk));
    CT_CHECK_TRUE(connector_test::wait_until(
        [&zeek_sink]() { return count_records(zeek_sink) >= 2; },
        std::chrono::seconds(3)));
    {
        const std::vector<json> records = read_records(zeek_sink);
        if (records.size() >= 2) {
            const std::string key = records[1].value("key", std::string());
            CT_CHECK_TRUE(key.rfind("probe-test:", 0) == 0);
            CT_CHECK_EQ(records[1]["value"].value("event_id", std::string()),
                        key.substr(std::string("probe-test:").size()));
        }
    }

    // 3) 未登记 stream：丢弃但 ACK，不产生记录。
    CT_CHECK_TRUE(send_expect_ack(zeek_fd, 3, "weird", R"({"ts":1798202098.0})", response,
                                  error));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CT_CHECK_EQ(count_records(zeek_sink), static_cast<std::size_t>(2));

    // 3b) 缺 ts：契约要求审计丢弃，不得用接收时刻伪造 observed_at；仍要 ACK
    //     （writer 只有拿到 ACK 才会前移 seq），且不进入 mock Kafka sink。
    CT_CHECK_TRUE(send_expect_ack(zeek_fd, 4, "conn", R"({"uid":"C-missing-ts"})", response,
                                  error));
    CT_CHECK_EQ(response.type, probe::connector::kFrameTypeAck);
    CT_CHECK_EQ(static_cast<int>(response.code), static_cast<int>(ErrorCode::kOk));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CT_CHECK_EQ(count_records(zeek_sink), static_cast<std::size_t>(2));

    // 4) Suricata EVE：仅 alert 落 probe.suricata.alert.v1。
    const int eve_fd = connect_unix(config.suricata.socket_path);
    CT_CHECK_TRUE(eve_fd >= 0);
    if (eve_fd < 0) {
        app.shutdown();
        ::close(zeek_fd);
        return;
    }
    const std::string non_alert =
        R"({"timestamp":"2026-12-25T12:34:56.789Z","event_type":"dns"})" + std::string("\n");
    const std::string alert =
        R"({"timestamp":"2026-12-25T12:34:56.789Z","event_type":"alert","community_id":"1:suricata","flow_id":7,"alert":{"signature_id":1}})" +
        std::string("\n");
    CT_CHECK_TRUE(send_text(eve_fd, non_alert + alert));
    CT_CHECK_TRUE(connector_test::wait_until(
        [&eve_sink]() { return count_records(eve_sink) >= 1; },
        std::chrono::seconds(3)));
    {
        const std::vector<json> records = read_records(eve_sink);
        CT_CHECK_EQ(records.size(), static_cast<std::size_t>(1));
        if (!records.empty()) {
            CT_CHECK_EQ(records[0].value("topic", std::string()),
                        std::string(probe::connector::kSuricataAlertTopic));
            CT_CHECK_EQ(records[0].value("key", std::string()), std::string("1:suricata"));
            CT_CHECK_EQ(records[0]["value"].value("event_type", std::string()),
                        std::string("suricata.alert"));
            CT_CHECK_EQ(records[0]["value"].value("source", std::string()),
                        std::string("suricata"));
        }
    }

    // 4b) alert 缺 timestamp：审计丢弃，不进入 sink，也不伪造 observed_at。
    CT_CHECK_TRUE(send_text(
        eve_fd, R"({"event_type":"alert","community_id":"1:no-ts"})" + std::string("\n")));
    CT_CHECK_TRUE(connector_test::wait_until(
        [&config]() {
            const json health = fetch_health(config.health.host, config.health.port);
            if (!health.is_object() || !health.contains("inputs") ||
                !health["inputs"].contains("suricata")) {
                return false;
            }
            return health["inputs"]["suricata"].value("invalid_timestamp",
                                                      std::uint64_t(0)) >= 1;
        },
        std::chrono::seconds(3)));
    CT_CHECK_EQ(count_records(eve_sink), static_cast<std::size_t>(1));

    // 5) Kafka 探活失败 -> C：状态文件先变 C，数据面回 KAFKA_UNAVAILABLE 且不写缓存。
    CT_CHECK_TRUE(connector_test::write_text_file(mock_status, "down\n"));
    CT_CHECK_TRUE(wait_state(config.control.state_file, "C", std::chrono::seconds(5)));
    (void)drain_responses(zeek_fd);  // C 切换广播（seq=0）
    const std::size_t zeek_before = count_records(zeek_sink);
    CT_CHECK_TRUE(probe::connector::send_request_frame(zeek_fd, 5, "conn", conn.dump(),
                                                       error));
    ResponseFrame c_response;
    CT_CHECK_TRUE(read_until_seq(zeek_fd, 5, c_response));
    CT_CHECK_EQ(c_response.type, probe::connector::kFrameTypeError);
    CT_CHECK_EQ(static_cast<int>(c_response.code),
                static_cast<int>(ErrorCode::kKafkaUnavailable));

    // C 期间 EVE 行也被丢弃（无响应通道）。
    CT_CHECK_TRUE(send_text(eve_fd, alert));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CT_CHECK_EQ(count_records(zeek_sink), zeek_before);
    CT_CHECK_EQ(count_records(eve_sink), static_cast<std::size_t>(1));

    // connector 不写缓存：mock 目录中除 per-topic NDJSON 外无其它文件。
    for (const auto& entry : std::filesystem::directory_iterator(config.kafka.mock.dir)) {
        CT_CHECK_EQ(entry.path().extension().string(), std::string(".ndjson"));
    }
    CT_CHECK_FALSE(std::filesystem::exists(config.kafka.mock.dir + "/cache"));
    CT_CHECK_FALSE(
        std::filesystem::exists(config.kafka.mock.dir + "/kafka-logs-push"));

    // 6) 探活恢复 -> A，数据面恢复接收（不需要重连）。
    std::error_code ec;
    std::filesystem::remove(mock_status, ec);
    CT_CHECK_TRUE(wait_state(config.control.state_file, "A", std::chrono::seconds(5)));
    CT_CHECK_TRUE(send_expect_ack(zeek_fd, 6, "conn", conn.dump(), response, error));
    CT_CHECK_EQ(static_cast<int>(response.code), static_cast<int>(ErrorCode::kOk));
    CT_CHECK_TRUE(connector_test::wait_until(
        [&zeek_sink, zeek_before]() { return count_records(zeek_sink) > zeek_before; },
        std::chrono::seconds(3)));

    // 7) A 状态优雅停机：数据面收到 CONNECTOR_STOPPING（writer 按 B 处理）。
    app.shutdown();
    ResponseFrame stopping;
    CT_CHECK_TRUE(read_response(zeek_fd, stopping));
    CT_CHECK_EQ(stopping.type, probe::connector::kFrameTypeError);
    CT_CHECK_EQ(static_cast<int>(stopping.code),
                static_cast<int>(ErrorCode::kConnectorStopping));
    CT_CHECK_EQ(stopping.seq, static_cast<std::uint64_t>(0));

    ::close(eve_fd);
    ::close(zeek_fd);
}

void run_second_instance(const ConnectorConfig& config) {
    ConnectorApp app(config);
    std::string error;
    CT_CHECK_TRUE(app.initialize(error));
    if (!error.empty()) {
        std::printf("initialize error: %s\n", error.c_str());
        return;
    }
    CT_CHECK_TRUE(wait_state(config.control.state_file, "A", std::chrono::seconds(5)));

    const std::string zeek_sink = config.kafka.mock.dir + "/probe.zeek.v1.ndjson";
    const std::size_t before = count_records(zeek_sink);
    const int fd = connect_unix(config.zeek.socket_path);
    CT_CHECK_TRUE(fd >= 0);
    if (fd < 0) {
        app.shutdown();
        return;
    }

    const json conn = {{"ts", 1798202099.0}, {"uid", "C9"}, {"community_id", "1:restart"}};
    ResponseFrame response;
    CT_CHECK_TRUE(send_expect_ack(fd, 1, "conn", conn.dump(), response, error));
    CT_CHECK_EQ(static_cast<int>(response.code), static_cast<int>(ErrorCode::kOk));
    CT_CHECK_TRUE(connector_test::wait_until(
        [&zeek_sink, before]() { return count_records(zeek_sink) > before; },
        std::chrono::seconds(3)));

    // 重启后的 connector 在 C 下停机：数据面应收到 KAFKA_UNAVAILABLE 而不是 STOPPING。
    CT_CHECK_TRUE(connector_test::write_text_file(config.kafka.mock.probe_file, "down\n"));
    CT_CHECK_TRUE(wait_state(config.control.state_file, "C", std::chrono::seconds(5)));
    (void)drain_responses(fd);
    app.shutdown();
    ResponseFrame frame;
    CT_CHECK_TRUE(read_response(fd, frame));
    CT_CHECK_EQ(frame.type, probe::connector::kFrameTypeError);
    CT_CHECK_EQ(static_cast<int>(frame.code),
                static_cast<int>(ErrorCode::kKafkaUnavailable));

    ::close(fd);
}

}  // namespace

int main() {
    connector_test::TempDir dir;
    CT_CHECK_TRUE(dir.valid());
    if (!dir.valid()) {
        return 1;
    }
    const std::string base = dir.path();

    ConnectorConfig config = make_config(base);
    config.health.port = pick_free_port();
    CT_CHECK_TRUE(config.health.port != 0);
    run_first_instance(config);

    ConnectorConfig restart_config = make_config(base);
    restart_config.health.port = 0;
    run_second_instance(restart_config);

    return connector_test::finish("connector_pipeline_test");
}
