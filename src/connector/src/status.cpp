#include "probe/connector/status.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "probe/connector/text.hpp"
#include "probe/connector/time_util.hpp"
#include "unix_socket.hpp"

namespace probe {
namespace connector {
namespace {

constexpr int kControlSendTimeoutMs = 200;
constexpr int kControlAcceptPollMs = 200;

std::string trim_whitespace(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = text.find_last_not_of(" \t\r\n");
    return text.substr(first, last - first + 1);
}

bool write_all_fd(int fd, const std::string& content) {
    std::size_t offset = 0;
    while (offset < content.size()) {
        const ssize_t written = ::write(fd, content.data() + offset, content.size() - offset);
        if (written > 0) {
            offset += static_cast<std::size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

}  // namespace

const char* control_state_name(ControlState state) noexcept {
    switch (state) {
        case ControlState::kA:
            return "A";
        case ControlState::kC:
            return "C";
    }
    return "C";
}

std::string status_to_json(const StatusSnapshot& snapshot) {
    nlohmann::json root;
    root["state"] = control_state_name(snapshot.state);
    root["epoch"] = snapshot.epoch;
    root["pid"] = snapshot.pid;
    root["boot_id"] = snapshot.boot_id;
    root["updated_monotonic_ms"] = snapshot.updated_monotonic_ms;
    root["reason"] = snapshot.reason;
    return root.dump();
}

std::string read_boot_id() {
    std::ifstream input("/proc/sys/kernel/random/boot_id");
    if (!input) {
        return "unknown";
    }
    std::string line;
    std::getline(input, line);
    line = trim_whitespace(line);
    return line.empty() ? "unknown" : line;
}

std::int64_t current_pid() {
    return static_cast<std::int64_t>(::getpid());
}

std::uint64_t make_epoch_ms() {
    const std::int64_t now = system_now_ms();
    return now <= 0 ? 1 : static_cast<std::uint64_t>(now);
}

StateFileWriter::StateFileWriter(std::string path)
    : path_(std::move(path)), temp_path_(path_ + ".tmp") {}

bool StateFileWriter::write(const std::string& content, std::string& error) {
    const int fd =
        ::open(temp_path_.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        error = "cannot open state temp file " + temp_path_ + ": " + std::strerror(errno);
        return false;
    }
    (void)::fchmod(fd, 0644);
    bool ok = write_all_fd(fd, content);
    if (ok && ::fsync(fd) != 0) {
        ok = false;
        error = "cannot fsync state file " + temp_path_ + ": " + std::strerror(errno);
    }
    if (::close(fd) != 0 && ok) {
        ok = false;
        error = "cannot close state file " + temp_path_ + ": " + std::strerror(errno);
    }
    if (!ok) {
        if (error.empty()) {
            error = "cannot write state file " + temp_path_;
        }
        ::unlink(temp_path_.c_str());
        return false;
    }
    if (::rename(temp_path_.c_str(), path_.c_str()) != 0) {
        error = "cannot rename state file to " + path_ + ": " + std::strerror(errno);
        ::unlink(temp_path_.c_str());
        return false;
    }
    // rename 后 fsync 父目录，保证崩溃恢复时状态文件不会回退。
    const auto slash = path_.find_last_of('/');
    const std::string directory = slash == std::string::npos ? "." : path_.substr(0, slash);
    const int dir_fd = ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd >= 0) {
        const int sync_result = ::fsync(dir_fd);
        ::close(dir_fd);
        if (sync_result != 0) {
            error = "cannot fsync state directory " + directory + ": " + std::strerror(errno);
            return false;
        }
    }
    return true;
}

void StateFileWriter::remove() noexcept {
    ::unlink(path_.c_str());
    ::unlink(temp_path_.c_str());
}

struct ControlUdsServer::Impl {
    Impl(std::string path, ConnectorMetrics& metrics_ref, ILogger& logger_ref)
        : socket_path(std::move(path)), metrics(metrics_ref), logger(logger_ref) {}

    std::string socket_path;
    ConnectorMetrics& metrics;
    ILogger& logger;
    internal::UnixListener listener;
    std::atomic<bool> stopping{false};
    std::thread accept_thread;
    std::mutex mutex;
    std::vector<int> clients;
    std::string latest_line;

    void accept_loop() {
        while (!stopping.load(std::memory_order_relaxed)) {
            std::string error;
            const int client = listener.accept_one(kControlAcceptPollMs, error);
            if (client < 0) {
                if (!stopping.load(std::memory_order_relaxed) && !error.empty()) {
                    logger.log(LogLevel::kWarn, "control: accept failed: " + error);
                }
                continue;
            }
            internal::set_send_timeout(client, kControlSendTimeoutMs);
            std::lock_guard<std::mutex> lock(mutex);
            if (!latest_line.empty() &&
                !internal::send_all(client, latest_line.data(), latest_line.size())) {
                ::close(client);
                continue;
            }
            clients.push_back(client);
            counter_add(metrics.control_clients_connected);
        }
    }

    void close_clients_locked() {
        for (const int client : clients) {
            ::close(client);
        }
        clients.clear();
    }
};

ControlUdsServer::ControlUdsServer(std::string socket_path, ConnectorMetrics& metrics,
                                   ILogger& logger)
    : impl_(std::make_unique<Impl>(std::move(socket_path), metrics, logger)) {}

ControlUdsServer::~ControlUdsServer() {
    stop();
}

bool ControlUdsServer::start(std::string& error) {
    if (impl_->accept_thread.joinable()) {
        return true;
    }
    std::string open_error;
    if (!impl_->listener.open(impl_->socket_path, open_error)) {
        error = "control socket: " + open_error;
        return false;
    }
    impl_->stopping.store(false, std::memory_order_relaxed);
    impl_->accept_thread = std::thread([this]() { impl_->accept_loop(); });
    return true;
}

void ControlUdsServer::stop() {
    impl_->stopping.store(true, std::memory_order_relaxed);
    // 先 join accept 线程再关闭 listener：accept_one 用 poll(200ms) 等待超时，
    // 这样不会出现“主线程关闭 fd、accept 线程仍 poll 同一 fd”的竞态。
    if (impl_->accept_thread.joinable()) {
        impl_->accept_thread.join();
    }
    impl_->listener.close();
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->close_clients_locked();
}

void ControlUdsServer::broadcast(const std::string& line) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->latest_line = line;
    auto it = impl_->clients.begin();
    while (it != impl_->clients.end()) {
        if (!internal::send_all(*it, line.data(), line.size())) {
            ::close(*it);
            it = impl_->clients.erase(it);
        } else {
            ++it;
        }
    }
}

StatusPublisher::StatusPublisher(StateFileWriter& writer, ControlUdsServer& control,
                                 ConnectorMetrics& metrics, ILogger& logger)
    : writer_(writer), control_(control), metrics_(metrics), logger_(logger) {}

void StatusPublisher::publish(const StatusSnapshot& snapshot) {
    const std::string line = status_to_json(snapshot);
    std::string error;
    if (!writer_.write(line + "\n", error)) {
        // 失败策略：状态文件是持久副本，控制 UDS 是实时通道；writer 的权威 A/C
        // 信号来自数据面逐帧响应（错误帧优先于状态文件）。写文件失败不阻断广播、
        // 不回滚内存状态（A/C 只由探活决定）：计数 state_file_errors 并记 error 日志，
        // 下一次心跳重试写盘，恢复后自动追平，避免磁盘故障让状态静默卡住。
        counter_add(metrics_.state_file_errors);
        logger_.log(LogLevel::kError,
                    "control: state file write failed: " + sanitize_text(error, 200));
    }
    control_.broadcast(line + "\n");
}

EgressStateMachine::EgressStateMachine(const ProbeConfig& config, std::uint32_t heartbeat_ms,
                                       std::uint64_t epoch, std::string boot_id,
                                       IKafkaProbe& probe, IStatusPublisher& publisher,
                                       IEgressListener& listener, ConnectorMetrics& metrics,
                                       ILogger& logger)
    : config_(config),
      heartbeat_ms_(heartbeat_ms),
      epoch_(epoch),
      boot_id_(std::move(boot_id)),
      probe_(probe),
      publisher_(publisher),
      listener_(listener),
      metrics_(metrics),
      logger_(logger) {}

EgressStateMachine::~EgressStateMachine() {
    stop();
}

void EgressStateMachine::start() {
    StatusSnapshot current;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (started_) {
            return;
        }
        started_ = true;
        updated_ms_ = monotonic_now_ms();
        current = snapshot_locked(updated_ms_);
    }
    publisher_.publish(current);
    std::lock_guard<std::mutex> lock(mutex_);
    if (stopping_.load(std::memory_order_relaxed)) {
        return;
    }
    thread_started_ = true;
    loop_thread_ = std::thread([this]() { loop(); });
}

void EgressStateMachine::stop() {
    stopping_.store(true, std::memory_order_relaxed);
    wake_.notify_all();
    if (loop_thread_.joinable()) {
        loop_thread_.join();
    }
}

bool EgressStateMachine::accepting_data() const noexcept {
    return accepting_.load(std::memory_order_acquire);
}

ControlState EgressStateMachine::state() const {
    return static_cast<ControlState>(state_atomic_.load(std::memory_order_acquire));
}

StatusSnapshot EgressStateMachine::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return snapshot_locked(monotonic_now_ms());
}

StatusSnapshot EgressStateMachine::snapshot_locked(std::uint64_t now_ms) const {
    StatusSnapshot current;
    current.state = state_;
    current.epoch = epoch_;
    current.pid = current_pid();
    current.boot_id = boot_id_;
    current.updated_monotonic_ms = updated_ms_;
    current.reason = reason_;
    current.starting = starting_;
    current.stopping = stopping_status_;
    current.consecutive_failures = consecutive_failures_;
    current.consecutive_successes = consecutive_successes_;
    current.failure_threshold = config_.failure_threshold;
    current.last_probe_monotonic_ms = last_probe_ms_;
    (void)now_ms;
    return current;
}

void EgressStateMachine::mark_stopping() {
    std::lock_guard<std::mutex> lock(mutex_);
    stopping_status_ = true;
}

void EgressStateMachine::handle_probe_result(bool ok, const std::string& error,
                                             std::uint64_t now_ms) {
    bool to_a = false;
    bool to_c = false;
    StatusSnapshot current;
    std::string clean_error;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        last_probe_ms_ = now_ms;
        if (ok) {
            consecutive_failures_ = 0;
            first_failure_ms_ = 0;
            if (state_ == ControlState::kC) {
                if (starting_) {
                    starting_ = false;
                    consecutive_successes_ = 1;
                    recovery_first_ok_ms_ = now_ms;
                    to_a = true;
                    reason_ = "startup_probe_ok";
                } else {
                    if (consecutive_successes_ == 0) {
                        recovery_first_ok_ms_ = now_ms;
                    }
                    ++consecutive_successes_;
                    const bool enough =
                        consecutive_successes_ >= config_.recovery_successes;
                    const bool stable =
                        now_ms >= recovery_first_ok_ms_ + config_.recovery_stable_ms;
                    if (enough && stable) {
                        to_a = true;
                        reason_ = "kafka_recovered";
                    }
                }
            }
        } else {
            clean_error = sanitize_text(error, 160);
            ++consecutive_failures_;
            consecutive_successes_ = 0;
            recovery_first_ok_ms_ = 0;
            if (first_failure_ms_ == 0) {
                first_failure_ms_ = now_ms;
            }
            if (state_ == ControlState::kA) {
                const bool threshold_reached =
                    consecutive_failures_ >= config_.failure_threshold;
                const bool window_elapsed =
                    config_.failure_window_ms > 0 &&
                    now_ms >= first_failure_ms_ + config_.failure_window_ms;
                if (threshold_reached || window_elapsed) {
                    to_c = true;
                    reason_ = clean_error.empty() ? "kafka_unavailable"
                                                  : "kafka_unavailable: " + clean_error;
                }
            } else if (starting_) {
                // 启动阶段已观察过失败：后续恢复必须满足 3 次 + 稳定窗口。
                starting_ = false;
                reason_ = clean_error.empty() ? "startup_probe_failed"
                                              : "startup_probe_failed: " + clean_error;
            }
        }
        if (to_a) {
            state_ = ControlState::kA;
            state_atomic_.store(static_cast<int>(ControlState::kA), std::memory_order_release);
            accepting_.store(false, std::memory_order_release);
            updated_ms_ = now_ms;
            counter_add(metrics_.state_changes);
        } else if (to_c) {
            state_ = ControlState::kC;
            state_atomic_.store(static_cast<int>(ControlState::kC), std::memory_order_release);
            accepting_.store(false, std::memory_order_release);
            updated_ms_ = now_ms;
            counter_add(metrics_.state_changes);
        }
        current = snapshot_locked(now_ms);
    }

    if (to_c) {
        publisher_.publish(current);
        logger_.log(LogLevel::kWarn, "state: C (" + sanitize_text(current.reason, 160) + ")");
        listener_.on_kafka_unavailable(current.reason);
    } else if (to_a) {
        // 先发布 A，再恢复数据面接收，避免 writer 看到“控制面 C 但数据可写”。
        publisher_.publish(current);
        accepting_.store(true, std::memory_order_release);
        logger_.log(LogLevel::kInfo, "state: A (" + sanitize_text(current.reason, 160) + ")");
        listener_.on_kafka_available(current.reason);
    }
}

void EgressStateMachine::heartbeat(std::uint64_t now_ms) {
    StatusSnapshot current;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        updated_ms_ = now_ms;
        current = snapshot_locked(now_ms);
    }
    publisher_.publish(current);
}

void EgressStateMachine::loop() {
    std::uint64_t next_probe = monotonic_now_ms();
    std::uint64_t next_heartbeat = monotonic_now_ms() + heartbeat_ms_;
    while (!stopping_.load(std::memory_order_relaxed)) {
        const std::uint64_t now = monotonic_now_ms();
        if (now >= next_probe) {
            std::string error;
            const bool ok = probe_.probe(error);
            handle_probe_result(ok, error, monotonic_now_ms());
            next_probe = monotonic_now_ms() + config_.interval_ms;
            continue;
        }
        if (now >= next_heartbeat) {
            heartbeat(monotonic_now_ms());
            next_heartbeat = monotonic_now_ms() + heartbeat_ms_;
            continue;
        }
        const std::uint64_t wait_ms = std::min(next_probe, next_heartbeat) - now;
        std::unique_lock<std::mutex> lock(mutex_);
        wake_.wait_for(lock, std::chrono::milliseconds(std::max<std::uint64_t>(wait_ms, 10)),
                       [this]() { return stopping_.load(std::memory_order_relaxed); });
    }
}

}  // namespace connector
}  // namespace probe
