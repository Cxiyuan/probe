#include "inputs.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <sys/socket.h>
#include <unistd.h>

#include "probe/connector/frames.hpp"
#include "probe/connector/text.hpp"
#include "unix_socket.hpp"

namespace probe {
namespace connector {
namespace internal {
namespace {

constexpr int kAcceptPollMs = 200;
constexpr int kResponseSendTimeoutMs = 200;

class ZeekConnection {
public:
    ZeekConnection(int fd, const ZeekInputConfig& config, std::uint64_t epoch,
                   ConnectorMetrics& metrics, AuditLog& audit, EventIngestor& ingestor)
        : fd_(fd),
          config_(config),
          epoch_(epoch),
          metrics_(metrics),
          audit_(audit),
          ingestor_(ingestor) {}

    ~ZeekConnection() {
        shutdown();
        join();
    }

    ZeekConnection(const ZeekConnection&) = delete;
    ZeekConnection& operator=(const ZeekConnection&) = delete;

    void start() { thread_ = std::thread([this]() { run(); }); }

    void shutdown() {
        stopping_.store(true, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(fd_mutex_);
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }

    void join() {
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    bool finished() const noexcept { return finished_.load(std::memory_order_acquire); }

    void notify_error(ErrorCode code, const std::string& message) {
        (void)send_frame(kFrameTypeError, 0, code, message);
    }

private:
    bool send_frame(std::uint8_t type, std::uint64_t seq, ErrorCode code,
                    const std::string& message) {
        std::lock_guard<std::mutex> send_lock(send_mutex_);
        std::lock_guard<std::mutex> fd_lock(fd_mutex_);
        if (fd_ < 0) {
            return false;
        }
        const bool sent = send_response_frame(fd_, epoch_, type, seq, code, message);
        if (!sent) {
            ::shutdown(fd_, SHUT_RDWR);
        }
        return sent;
    }

    void maybe_ack(std::uint64_t seq, std::uint64_t& frames_since_ack,
                   std::chrono::steady_clock::time_point& last_ack) {
        ++frames_since_ack;
        const auto now = std::chrono::steady_clock::now();
        const bool by_count =
            config_.ack_every_frames > 0 && frames_since_ack >= config_.ack_every_frames;
        const bool by_time =
            config_.ack_interval_ms > 0 &&
            now - last_ack >= std::chrono::milliseconds(config_.ack_interval_ms);
        if (!by_count && !by_time) {
            return;
        }
        if (send_frame(kFrameTypeAck, seq, ErrorCode::kOk, "")) {
            frames_since_ack = 0;
            last_ack = now;
        }
    }

    void run() {
        std::uint64_t last_seq = 0;
        bool have_seq = false;
        std::uint64_t retry_seq = 0;
        bool retry_expected = false;
        std::uint64_t frames_since_ack = 0;
        auto last_ack = std::chrono::steady_clock::now();

        for (;;) {
            if (stopping_.load(std::memory_order_relaxed)) {
                (void)send_frame(kFrameTypeError, 0, ErrorCode::kConnectorStopping,
                                "connector stopping");
                break;
            }
            RequestFrame frame;
            ErrorCode code = ErrorCode::kProtocol;
            std::string message;
            bool seq_valid = false;
            const ReadStatus status =
                read_request_frame(fd_, kMaxRequestFrameBytes, frame, code, message, seq_valid);
            if (status == ReadStatus::kEof) {
                break;
            }
            if (status == ReadStatus::kTimeout) {
                continue;
            }
            if (status == ReadStatus::kIoError) {
                break;
            }
            if (status == ReadStatus::kProtocol) {
                counter_add(metrics_.zeek_invalid_frames);
                audit_.error("protocol", sanitize_text(message, 160));
                (void)send_frame(kFrameTypeError, seq_valid ? frame.seq : 0, code,
                                message);
                break;
            }

            counter_add(metrics_.zeek_frames_received);
            // BACKPRESSURE 后 writer 允许重发同一帧（seq 不变），这是唯一允许
            // “seq 不递增”的场景；其它回退/重复一律按协议错误处理。
            const bool is_retry =
                have_seq && retry_expected && frame.seq == retry_seq;
            if (have_seq && !is_retry && frame.seq <= last_seq) {
                counter_add(metrics_.zeek_invalid_frames);
                audit_.error("protocol", "non-monotonic seq");
                (void)send_frame(kFrameTypeError, frame.seq, ErrorCode::kProtocol,
                                 "seq must strictly increase within a connection");
                break;
            }
            if (!is_retry) {
                retry_expected = false;
                last_seq = frame.seq;
                have_seq = true;
            }

            if (stopping_.load(std::memory_order_relaxed)) {
                (void)send_frame(kFrameTypeError, frame.seq, ErrorCode::kConnectorStopping,
                                 "connector stopping");
                break;
            }

            const IngestResult result =
                ingestor_.ingest_zeek(frame.stream, std::move(frame.payload));
            retry_expected = false;
            switch (result) {
                case IngestResult::kAccepted:
                case IngestResult::kDropped:
                    maybe_ack(frame.seq, frames_since_ack, last_ack);
                    break;
                case IngestResult::kBackpressure:
                    retry_seq = frame.seq;
                    retry_expected = true;
                    if (!send_frame(kFrameTypeError, frame.seq, ErrorCode::kBackpressure,
                                    "connector input queue is full; retain and retry")) {
                        stopping_.store(true, std::memory_order_relaxed);
                    }
                    break;
                case IngestResult::kUnavailable:
                    // C 的权威信号：逐帧回 KAFKA_UNAVAILABLE，且不关闭连接。
                    if (!send_frame(kFrameTypeError, frame.seq,
                                    ErrorCode::kKafkaUnavailable,
                                    "kafka unavailable; stop business, do not cache")) {
                        stopping_.store(true, std::memory_order_relaxed);
                    }
                    break;
            }
        }

        {
            std::lock_guard<std::mutex> lock(fd_mutex_);
            if (fd_ >= 0) {
                ::close(fd_);
                fd_ = -1;
            }
        }
        if (metrics_.zeek_active_connections.load(std::memory_order_relaxed) > 0) {
            metrics_.zeek_active_connections.fetch_sub(1, std::memory_order_relaxed);
        }
        audit_.event("zeek_disconnect", "connection closed");
        finished_.store(true, std::memory_order_release);    }

    int fd_;
    std::mutex fd_mutex_;
    std::mutex send_mutex_;
    const ZeekInputConfig& config_;
    std::uint64_t epoch_;
    ConnectorMetrics& metrics_;
    AuditLog& audit_;
    EventIngestor& ingestor_;
    std::atomic<bool> stopping_{false};
    std::atomic<bool> finished_{false};
    std::thread thread_;
};

struct ZeekInputServer::Impl {
    Impl(const ZeekInputConfig& config_ref, std::uint64_t epoch_ref, ConnectorMetrics& metrics_ref,
         AuditLog& audit_ref, EventIngestor& ingestor_ref, ILogger& logger_ref)
        : config(config_ref),
          epoch(epoch_ref),
          metrics(metrics_ref),
          audit(audit_ref),
          ingestor(ingestor_ref),
          logger(logger_ref) {}

    const ZeekInputConfig& config;
    std::uint64_t epoch;
    ConnectorMetrics& metrics;
    AuditLog& audit;
    EventIngestor& ingestor;
    ILogger& logger;
    UnixListener listener;
    std::atomic<bool> stopping{false};
    std::thread accept_thread;
    std::mutex mutex;
    std::vector<std::shared_ptr<ZeekConnection>> connections;

    void prune() {
        std::vector<std::shared_ptr<ZeekConnection>> finished;
        {
            std::lock_guard<std::mutex> lock(mutex);
            auto it = connections.begin();
            while (it != connections.end()) {
                if ((*it)->finished()) {
                    finished.push_back(*it);
                    it = connections.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (const auto& connection : finished) {
            connection->join();
        }
    }

    void accept_loop() {
        while (!stopping.load(std::memory_order_relaxed)) {
            std::string error;
            const int fd = listener.accept_one(kAcceptPollMs, error);
            if (fd < 0) {
                if (!stopping.load(std::memory_order_relaxed) && !error.empty()) {
                    logger.log(LogLevel::kWarn, "zeek: accept failed: " + error);
                }
                prune();
                continue;
            }
            set_send_timeout(fd, kResponseSendTimeoutMs);
            prune();
            counter_add(metrics.zeek_connections_accepted);
            counter_add(metrics.zeek_active_connections);
            auto connection = std::make_shared<ZeekConnection>(
                fd, config, epoch, metrics, audit, ingestor);
            {
                std::lock_guard<std::mutex> lock(mutex);
                connections.push_back(connection);
            }
            connection->start();
            audit.event("zeek_connect", "writer connected");
        }
    }

    void notify(ErrorCode code, const std::string& message) {
        std::vector<std::shared_ptr<ZeekConnection>> copy;
        {
            std::lock_guard<std::mutex> lock(mutex);
            copy = connections;
        }
        for (const auto& connection : copy) {
            connection->notify_error(code, message);
        }
    }

    void stop() {
        stopping.store(true, std::memory_order_relaxed);
        // 先 join accept 线程再关闭 listener：避免 accept 线程 poll 的 fd
        // 被主线程关闭/复用（accept_one 的 poll 超时为 200ms，join 有界）。
        if (accept_thread.joinable()) {
            accept_thread.join();
        }
        listener.close();
        std::vector<std::shared_ptr<ZeekConnection>> copy;
        {
            std::lock_guard<std::mutex> lock(mutex);
            copy = connections;
        }
        for (const auto& connection : copy) {
            connection->shutdown();
        }
        for (const auto& connection : copy) {
            connection->join();
        }
        std::lock_guard<std::mutex> lock(mutex);
        connections.clear();
    }
};

class EveConnection {
public:
    EveConnection(int fd, const SuricataInputConfig& config, ConnectorMetrics& metrics,
                  AuditLog& audit, EventIngestor& ingestor)
        : fd_(fd),
          config_(config),
          metrics_(metrics),
          audit_(audit),
          ingestor_(ingestor) {}

    ~EveConnection() {
        shutdown();
        join();
    }

    EveConnection(const EveConnection&) = delete;
    EveConnection& operator=(const EveConnection&) = delete;

    void start() { thread_ = std::thread([this]() { run(); }); }

    void shutdown() {
        stopping_.store(true, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(fd_mutex_);
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }

    void join() {
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    bool finished() const noexcept { return finished_.load(std::memory_order_acquire); }

private:
    void run() {
        std::string buffer;
        char chunk[8192];
        while (!stopping_.load(std::memory_order_relaxed)) {
            const long received = read_some(fd_, chunk, sizeof(chunk));
            if (received == 0) {
                break;
            }
            if (received < 0) {
                if (!stopping_.load(std::memory_order_relaxed)) {
                    audit_.error("eve_read_error", "suricata EVE read failed");
                }
                break;
            }
            buffer.append(chunk, static_cast<std::size_t>(received));
            for (;;) {
                const auto newline = buffer.find('\n');
                if (newline == std::string::npos) {
                    break;
                }
                std::string line = buffer.substr(0, newline);
                buffer.erase(0, newline + 1);
                if (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                if (line.empty()) {
                    continue;
                }
                if (line.size() > config_.max_line_bytes) {
                    counter_add(metrics_.eve_line_too_long);
                    audit_.drop("eve_line_too_long", "EVE line exceeds max_line_bytes");
                    stopping_.store(true, std::memory_order_relaxed);
                    break;
                }
                counter_add(metrics_.eve_lines_received);
                (void)ingestor_.ingest_eve_line(std::move(line));
            }
            if (stopping_.load(std::memory_order_relaxed)) {
                break;
            }
            if (buffer.size() > config_.max_line_bytes) {
                counter_add(metrics_.eve_line_too_long);
                audit_.drop("eve_line_too_long", "EVE line exceeds max_line_bytes");
                break;
            }
        }
        {
            std::lock_guard<std::mutex> lock(fd_mutex_);
            if (fd_ >= 0) {
                ::close(fd_);
                fd_ = -1;
            }
        }
        if (metrics_.eve_active_connections.load(std::memory_order_relaxed) > 0) {
            metrics_.eve_active_connections.fetch_sub(1, std::memory_order_relaxed);
        }
        audit_.event("eve_disconnect", "suricata EVE connection closed");
        finished_.store(true, std::memory_order_release);
    }

    int fd_;
    std::mutex fd_mutex_;
    const SuricataInputConfig& config_;
    ConnectorMetrics& metrics_;
    AuditLog& audit_;
    EventIngestor& ingestor_;
    std::atomic<bool> stopping_{false};
    std::atomic<bool> finished_{false};
    std::thread thread_;
};

struct EveInputServer::Impl {
    Impl(const SuricataInputConfig& config_ref, ConnectorMetrics& metrics_ref, AuditLog& audit_ref,
         EventIngestor& ingestor_ref, ILogger& logger_ref)
        : config(config_ref),
          metrics(metrics_ref),
          audit(audit_ref),
          ingestor(ingestor_ref),
          logger(logger_ref) {}

    const SuricataInputConfig& config;
    ConnectorMetrics& metrics;
    AuditLog& audit;
    EventIngestor& ingestor;
    ILogger& logger;
    UnixListener listener;
    std::atomic<bool> stopping{false};
    std::thread accept_thread;
    std::mutex mutex;
    std::vector<std::shared_ptr<EveConnection>> connections;

    void prune() {
        std::vector<std::shared_ptr<EveConnection>> finished;
        {
            std::lock_guard<std::mutex> lock(mutex);
            auto it = connections.begin();
            while (it != connections.end()) {
                if ((*it)->finished()) {
                    finished.push_back(*it);
                    it = connections.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (const auto& connection : finished) {
            connection->join();
        }
    }

    void accept_loop() {
        while (!stopping.load(std::memory_order_relaxed)) {
            std::string error;
            const int fd = listener.accept_one(kAcceptPollMs, error);
            if (fd < 0) {
                if (!stopping.load(std::memory_order_relaxed) && !error.empty()) {
                    logger.log(LogLevel::kWarn, "suricata: accept failed: " + error);
                }
                prune();
                continue;
            }
            prune();
            counter_add(metrics.eve_connections_accepted);
            counter_add(metrics.eve_active_connections);
            auto connection =
                std::make_shared<EveConnection>(fd, config, metrics, audit, ingestor);
            {
                std::lock_guard<std::mutex> lock(mutex);
                connections.push_back(connection);
            }
            connection->start();
            audit.event("eve_connect", "suricata EVE connected");
        }
    }

    void stop() {
        stopping.store(true, std::memory_order_relaxed);
        // 同 ZeekInputServer：先 join 再关闭 listener，避免 poll/close 竞态。
        if (accept_thread.joinable()) {
            accept_thread.join();
        }
        listener.close();
        std::vector<std::shared_ptr<EveConnection>> copy;
        {
            std::lock_guard<std::mutex> lock(mutex);
            copy = connections;
        }
        for (const auto& connection : copy) {
            connection->shutdown();
        }
        for (const auto& connection : copy) {
            connection->join();
        }
        std::lock_guard<std::mutex> lock(mutex);
        connections.clear();
    }
};

}  // namespace

ZeekInputServer::ZeekInputServer(const ZeekInputConfig& config, std::uint64_t epoch,
                                 ConnectorMetrics& metrics, AuditLog& audit,
                                 EventIngestor& ingestor, ILogger& logger)
    : impl_(std::make_unique<Impl>(config, epoch, metrics, audit, ingestor, logger)) {}

ZeekInputServer::~ZeekInputServer() {
    stop();
}

bool ZeekInputServer::start(std::string& error) {
    std::string open_error;
    if (!impl_->listener.open(impl_->config.socket_path, open_error)) {
        error = "zeek input socket: " + open_error;
        return false;
    }
    impl_->stopping.store(false, std::memory_order_relaxed);
    impl_->accept_thread = std::thread([this]() { impl_->accept_loop(); });
    return true;
}

void ZeekInputServer::stop() {
    impl_->stop();
}

void ZeekInputServer::notify_kafka_unavailable(const std::string& reason) {
    impl_->notify(ErrorCode::kKafkaUnavailable,
                  reason.empty() ? "kafka unavailable" : reason);
}

void ZeekInputServer::notify_connector_stopping(const std::string& reason) {
    impl_->notify(ErrorCode::kConnectorStopping,
                  reason.empty() ? "connector stopping" : reason);
}

EveInputServer::EveInputServer(const SuricataInputConfig& config, ConnectorMetrics& metrics,
                               AuditLog& audit, EventIngestor& ingestor, ILogger& logger)
    : impl_(std::make_unique<Impl>(config, metrics, audit, ingestor, logger)) {}

EveInputServer::~EveInputServer() {
    stop();
}

bool EveInputServer::start(std::string& error) {
    std::string open_error;
    if (!impl_->listener.open(impl_->config.socket_path, open_error)) {
        error = "suricata input socket: " + open_error;
        return false;
    }
    impl_->stopping.store(false, std::memory_order_relaxed);
    impl_->accept_thread = std::thread([this]() { impl_->accept_loop(); });
    return true;
}

void EveInputServer::stop() {
    impl_->stop();
}

}  // namespace internal
}  // namespace connector
}  // namespace probe
