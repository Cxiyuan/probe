#include "UdsClient.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <exception>
#include <fstream>
#include <iterator>
#include <string_view>
#include <utility>
#include <vector>

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace probe {
namespace writer {
namespace {

using Clock = std::chrono::steady_clock;

std::int64_t wall_clock_ns() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string sanitize_detail(std::string_view text, std::size_t max_len = 160) {
    std::string out;
    out.reserve(std::min(text.size(), max_len));
    for (const char value : text) {
        if (out.size() >= max_len) {
            break;
        }
        const unsigned char byte = static_cast<unsigned char>(value);
        out.push_back(byte < 0x20U || byte == 0x7fU ? ' ' : value);
    }
    return out;
}

bool json_string_field(std::string_view text, std::string_view key, std::string& value) {
    const std::string quoted_key = "\"" + std::string(key) + "\"";
    const std::size_t key_pos = text.find(quoted_key);
    if (key_pos == std::string_view::npos) {
        return false;
    }
    std::size_t pos = text.find(':', key_pos + quoted_key.size());
    if (pos == std::string_view::npos) {
        return false;
    }
    ++pos;
    while (pos < text.size() &&
           (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\n' || text[pos] == '\r')) {
        ++pos;
    }
    if (pos >= text.size() || text[pos] != '"') {
        return false;
    }
    ++pos;
    value.clear();
    while (pos < text.size()) {
        const char value_char = text[pos];
        if (value_char == '"') {
            return true;
        }
        if (value_char == '\\') {
            // The connector only writes simple state strings; reject escaped
            // content rather than implementing a full JSON unescaper.
            return false;
        }
        value.push_back(value_char);
        ++pos;
    }
    return false;
}

std::chrono::milliseconds milliseconds(int value) {
    return std::chrono::milliseconds(value < 0 ? 0 : value);
}

}  // namespace

UdsClient::UdsClient(UdsClientConfig config, AuditSink audit_sink)
    : config_(std::move(config)),
      audit_sink_(std::move(audit_sink)),
      queue_(config_.queue_capacity, config_.queue_bytes),
      backpressure_delay_ms_(config_.reconnect_initial_ms) {}

UdsClient::~UdsClient() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        stopping_ = true;
        finishing_ = true;
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
        cv_.notify_all();
    }
    if (sender_.joinable()) {
        sender_.join();
    }
    flush_audits();
}

bool UdsClient::start(std::string& error) {
    std::lock_guard<std::mutex> lock(mu_);
    if (started_) {
        error = "writer client already started";
        return false;
    }
    try {
        sender_ = std::thread(&UdsClient::sender_loop, this);
    } catch (const std::exception& exception) {
        error = std::string("cannot start writer thread: ") + exception.what();
        return false;
    } catch (...) {
        error = "cannot start writer thread";
        return false;
    }
    started_ = true;
    return true;
}

bool UdsClient::enqueue(std::string payload) {
    std::lock_guard<std::mutex> lock(mu_);
    if (stopping_ || finishing_) {
        ++dropped_finish_;
        return false;
    }
    if (kafka_unavailable_) {
        ++dropped_c_state_;
        if (dropped_c_state_ == 1 || dropped_c_state_ % 1024 == 0) {
            queue_audit_locked("c_state_drop_new", stats_detail_locked());
        }
        return false;
    }
    if (payload.empty()) {
        ++dropped_invalid_;
        queue_audit_locked("empty_payload", "");
        return false;
    }
    if (queue_.push(std::move(payload)) == PayloadQueue::PushResult::kFull) {
        const std::uint64_t dropped = queue_.dropped_count();
        if (dropped == 1 || dropped % 1024 == 0) {
            queue_audit_locked("queue_drop_new", stats_detail_locked());
        }
        return false;
    }
    cv_.notify_all();
    return true;
}

void UdsClient::emit_periodic_audit() {
    if (config_.audit_interval_ms <= 0) {
        return;
    }
    bool due = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const auto now = Clock::now();
        if (last_audit_.time_since_epoch().count() == 0 ||
            now - last_audit_ >= milliseconds(config_.audit_interval_ms)) {
            last_audit_ = now;
            queue_audit_locked("stats", stats_detail_locked());
            due = true;
        }
    }
    if (due) {
        flush_audits();
    }
}

void UdsClient::finish() {
    std::unique_lock<std::mutex> lock(mu_);
    if (finish_started_) {
        lock.unlock();
        if (sender_.joinable()) {
            sender_.join();
        }
        return;
    }
    finish_started_ = true;
    finishing_ = true;
    cv_.notify_all();

    const auto deadline = Clock::now() + milliseconds(config_.flush_timeout_ms);
    while (!stopping_ && !kafka_unavailable_) {
        const bool drained = queue_.empty() && inflight_.empty() && resend_.empty() &&
                             !preparing_ && !backpressure_;
        if (drained) {
            break;
        }
        if (Clock::now() >= deadline) {
            break;
        }
        cv_.wait_for(lock, std::chrono::milliseconds(50));
    }

    stopping_ = true;
    if (fd_ >= 0) {
        ::shutdown(fd_, SHUT_RDWR);
    }
    cv_.notify_all();
    lock.unlock();

    flush_audits();
    if (sender_.joinable()) {
        sender_.join();
    }
    flush_audits();

    lock.lock();
    count_shutdown_drops_locked();
    if (!final_audited_) {
        final_audited_ = true;
        queue_audit_locked("final", stats_detail_locked());
    }
    lock.unlock();
    flush_audits();
}

ClientStats UdsClient::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    ClientStats stats;
    stats.kafka_unavailable = kafka_unavailable_;
    stats.connected = connected_;
    stats.enqueued = queue_.enqueued();
    stats.sent_frames = sent_frames_;
    stats.acked_frames = acked_frames_;
    stats.requeued_frames = requeued_frames_;
    stats.connects = connects_;
    stats.connect_failures = connect_failures_;
    stats.dropped_queue_full = queue_.dropped_count();
    stats.dropped_queue_bytes = queue_.dropped_bytes();
    stats.dropped_c_state = dropped_c_state_;
    stats.dropped_finish = dropped_finish_;
    stats.dropped_invalid = dropped_invalid_;
    stats.dropped_oversize = dropped_oversize_;
    stats.backpressure_retries = backpressure_retries_;
    stats.protocol_errors = protocol_errors_;
    stats.kafka_unavailable_events = kafka_unavailable_events_;
    stats.connector_stopping_events = connector_stopping_events_;
    stats.recovery_events = recovery_events_;
    stats.half_frames = half_frames_;
    stats.queue_frames = queue_.count();
    stats.queue_bytes = queue_.bytes();
    stats.queue_capacity = queue_.max_count();
    stats.queue_byte_limit = queue_.max_bytes();
    stats.inflight_frames = inflight_.size();
    stats.inflight_bytes = inflight_bytes_;
    return stats;
}

void UdsClient::sender_loop() {
    std::uint64_t backoff_ms = static_cast<std::uint64_t>(config_.reconnect_initial_ms);

    for (;;) {
        flush_audits();
        std::unique_lock<std::mutex> lock(mu_);
        if (stopping_) {
            break;
        }

        if (kafka_unavailable_) {
            lock.unlock();
            // stat() must never run under mu_: a hung filesystem would block
            // enqueue() on Zeek's logging thread.
            capture_c_entry_stamp();
            const bool recovered = check_state_recovery();
            lock.lock();
            if (stopping_) {
                break;
            }
            if (recovered && kafka_unavailable_) {
                kafka_unavailable_ = false;
                ++recovery_events_;
                queue_audit_locked("kafka_recovered", stats_detail_locked());
                backoff_ms = static_cast<std::uint64_t>(config_.reconnect_initial_ms);
            }
            if (kafka_unavailable_) {
                cv_.wait_for(lock, milliseconds(config_.state_poll_ms), [this] {
                    return stopping_ || !kafka_unavailable_;
                });
                continue;
            }
            lock.unlock();
            continue;
        }

        if (connection_failed_) {
            lock.unlock();
            teardown_connection(true);
            flush_audits();
            std::unique_lock<std::mutex> wait_lock(mu_);
            cv_.wait_for(wait_lock, std::chrono::milliseconds(backoff_ms), [this] {
                return stopping_ || kafka_unavailable_;
            });
            backoff_ms = std::min<std::uint64_t>(backoff_ms * 2U,
                                                 static_cast<std::uint64_t>(
                                                     config_.reconnect_max_ms));
            continue;
        }

        if (fd_ < 0) {
            lock.unlock();
            if (reader_.joinable()) {
                // Defensive: the sender is the only thread joining readers.
                reader_.join();
            }
            std::string connect_error;
            const int fd = connect_once(connect_error);
            lock.lock();
            if (stopping_) {
                if (fd >= 0) {
                    ::close(fd);
                }
                break;
            }
            if (fd < 0) {
                ++connect_failures_;
                const auto now = Clock::now();
                if (last_connect_audit_.time_since_epoch().count() == 0 ||
                    now - last_connect_audit_ >= std::chrono::seconds(1)) {
                    last_connect_audit_ = now;
                    queue_audit_locked("connect_failed",
                                       "reason=" + sanitize_detail(connect_error));
                }
                lock.unlock();
                flush_audits();
                std::unique_lock<std::mutex> wait_lock(mu_);
                cv_.wait_for(wait_lock, std::chrono::milliseconds(backoff_ms), [this] {
                    return stopping_ || kafka_unavailable_;
                });
                backoff_ms = std::min<std::uint64_t>(
                    backoff_ms * 2U,
                    static_cast<std::uint64_t>(config_.reconnect_max_ms));
                continue;
            }

            fd_ = fd;
            connected_ = true;
            ++connection_generation_;
            epoch_set_ = false;
            epoch_ = 0;
            next_seq_ = 1;
            last_sent_seq_ = 0;
            highest_acked_ = 0;
            inflight_.clear();
            inflight_bytes_ = 0;
            backpressure_.reset();
            backpressure_delay_ms_ = config_.reconnect_initial_ms;
            ++connects_;
            queue_audit_locked("connect", stats_detail_locked());
            try {
                reader_ = std::thread(&UdsClient::reader_loop, this, fd,
                                      connection_generation_);
            } catch (const std::exception& exception) {
                connected_ = false;
                fd_ = -1;
                ::close(fd);
                ++connect_failures_;
                queue_audit_locked("reader_thread_failed",
                                   sanitize_detail(exception.what()));
                lock.unlock();
                flush_audits();
                continue;
            } catch (...) {
                connected_ = false;
                fd_ = -1;
                ::close(fd);
                ++connect_failures_;
                queue_audit_locked("reader_thread_failed", "unknown error");
                lock.unlock();
                flush_audits();
                continue;
            }
            backoff_ms = static_cast<std::uint64_t>(config_.reconnect_initial_ms);
            lock.unlock();
            continue;
        }

        // Connected. A frame rejected with BACKPRESSURE is retried first and
        // no later frame is sent while it is pending.
        if (backpressure_) {
            const auto now = Clock::now();
            if (now < backpressure_->due) {
                cv_.wait_until(lock, backpressure_->due, [this] {
                    return stopping_ || kafka_unavailable_ || connection_failed_;
                });
                continue;
            }
            PendingFrame pending = std::move(*backpressure_);
            backpressure_.reset();
            if (stopping_) {
                ++dropped_finish_;
                lock.unlock();
                break;
            }
            if (kafka_unavailable_ || connection_failed_) {
                // C drops the retry payload by design (no cache). A plain
                // connection failure keeps it for the next connection: the
                // frame will be re-encoded with a fresh seq.
                if (kafka_unavailable_) {
                    ++dropped_c_state_;
                } else {
                    resend_.push_front(std::move(pending.payload));
                }
                lock.unlock();
                continue;
            }
            std::string encode_error;
            std::string frame;
            if (!encode_request_frame(pending.seq, config_.stream, pending.payload, frame,
                                      encode_error)) {
                ++dropped_invalid_;
                queue_audit_locked("frame_dropped",
                                   "reason=" + sanitize_detail(encode_error));
                lock.unlock();
                flush_audits();
                continue;
            }
            inflight_bytes_ += pending.payload.size();
            inflight_.emplace(pending.seq, pending.payload);
            const int fd = fd_;
            lock.unlock();

            std::string write_error;
            std::size_t partial = 0;
            if (!write_all(fd, frame, write_error, partial)) {
                std::lock_guard<std::mutex> relock(mu_);
                if (partial > 0) {
                    // A request frame was only partially written before the
                    // connection failed; the whole payload is requeued and
                    // re-sent, so count/audit the half frame like the reader
                    // does for responses.
                    ++half_frames_;
                    queue_audit_locked("half_frame",
                                       "request bytes=" + std::to_string(partial));
                }
                mark_connection_failed_locked(
                    "backpressure_retry_failed", sanitize_detail(write_error));
                continue;
            }
            {
                std::lock_guard<std::mutex> relock(mu_);
                ++sent_frames_;
                ++backpressure_retries_;
                queue_audit_locked("backpressure_retry",
                                   "seq=" + std::to_string(pending.seq) + " " +
                                       stats_detail_locked());
            }
            flush_audits();
            continue;
        }

        if (inflight_.size() >= config_.max_inflight_frames ||
            inflight_bytes_ >= config_.max_inflight_bytes) {
            cv_.wait_for(lock, std::chrono::milliseconds(100), [this] {
                return stopping_ || kafka_unavailable_ || connection_failed_;
            });
            continue;
        }

        std::string payload;
        if (!resend_.empty()) {
            payload = std::move(resend_.front());
            resend_.pop_front();
        } else if (!queue_.empty()) {
            if (!queue_.pop(payload)) {
                continue;
            }
        } else {
            cv_.wait_for(lock, std::chrono::milliseconds(200), [this] {
                return stopping_ || kafka_unavailable_ || connection_failed_ ||
                       !queue_.empty() || !resend_.empty();
            });
            continue;
        }
        preparing_ = true;

        const std::uint64_t seq = next_seq_;
        lock.unlock();

        std::string frame;
        std::string encode_error;
        if (!encode_request_frame(seq, config_.stream, payload, frame, encode_error)) {
            std::lock_guard<std::mutex> relock(mu_);
            preparing_ = false;
            ++dropped_invalid_;
            queue_audit_locked("frame_dropped",
                               "reason=" + sanitize_detail(encode_error));
            continue;
        }

        lock.lock();
        if (stopping_) {
            preparing_ = false;
            ++dropped_finish_;
            lock.unlock();
            break;
        }
        if (kafka_unavailable_) {
            preparing_ = false;
            ++dropped_c_state_;
            lock.unlock();
            continue;
        }
        if (connection_failed_) {
            resend_.push_front(std::move(payload));
            preparing_ = false;
            lock.unlock();
            continue;
        }
        if (payload.size() > config_.max_inflight_bytes) {
            // A single record larger than the whole inflight byte window can
            // never be admitted. Drop it instead of requeueing forever (a
            // permanent requeue+backoff loop would also block later frames).
            preparing_ = false;
            ++dropped_oversize_;
            queue_audit_locked("frame_too_large",
                               "bytes=" + std::to_string(payload.size()) +
                                   " limit=" + std::to_string(config_.max_inflight_bytes));
            lock.unlock();
            flush_audits();
            continue;
        }
        if (inflight_bytes_ + payload.size() > config_.max_inflight_bytes) {
            resend_.push_front(std::move(payload));
            preparing_ = false;
            cv_.wait_for(lock, std::chrono::milliseconds(50), [this] {
                return stopping_ || kafka_unavailable_ || connection_failed_;
            });
            lock.unlock();
            continue;
        }
        inflight_bytes_ += payload.size();
        inflight_.emplace(seq, std::move(payload));
        preparing_ = false;
        last_sent_seq_ = seq;
        next_seq_ = seq + 1;
        const int fd = fd_;
        lock.unlock();

        std::string write_error;
        std::size_t partial = 0;
        if (!write_all(fd, frame, write_error, partial)) {
            std::lock_guard<std::mutex> relock(mu_);
            if (partial > 0) {
                ++half_frames_;
                queue_audit_locked("half_frame",
                                   "request bytes=" + std::to_string(partial));
            }
            mark_connection_failed_locked("send_failed", sanitize_detail(write_error));
            continue;
        }
        {
            std::lock_guard<std::mutex> relock(mu_);
            ++sent_frames_;
        }
        flush_audits();
    }

    // Sender shutdown: wake/join the reader, close the socket. Unacked frames
    // are only dropped by finish() (which owns orderly shutdown accounting).
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }
    if (reader_.joinable()) {
        reader_.join();
    }
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        connected_ = false;
        connection_failed_ = false;
    }
    flush_audits();
}

void UdsClient::reader_loop(int fd, std::uint64_t generation) {
    ResponseParser parser;
    char buffer[8192];

    const auto fail = [&](const std::string& event, const std::string& detail,
                          bool count_half_frame) {
        std::lock_guard<std::mutex> lock(mu_);
        if (count_half_frame && parser.buffered_bytes() > 0) {
            ++half_frames_;
            queue_audit_locked("half_frame",
                               "bytes=" + std::to_string(parser.buffered_bytes()));
        }
        if (stopping_ || kafka_unavailable_) {
            return;
        }
        mark_connection_failed_locked(event, detail);
    };

    for (;;) {
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || kafka_unavailable_ || connection_generation_ != generation ||
                fd_ != fd) {
                return;
            }
        }

        pollfd descriptor{};
        descriptor.fd = fd;
        descriptor.events = POLLIN;
        const int poll_result = ::poll(&descriptor, 1, 200);
        if (poll_result == 0) {
            continue;
        }
        if (poll_result < 0) {
            if (errno == EINTR) {
                continue;
            }
            fail("response_poll_failed", std::strerror(errno), true);
            return;
        }
        // Drain readable bytes before acting on POLLHUP/POLLERR: Linux
        // reports POLLIN|POLLHUP when the peer wrote a partial frame and then
        // closed. Failing on the hangup first would lose those bytes and
        // undercount half frames.
        if ((descriptor.revents & POLLIN) == 0) {
            if ((descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                fail("response_hangup", "poll revents", true);
                return;
            }
            continue;
        }

        const ssize_t received = ::recv(fd, buffer, sizeof(buffer), 0);
        if (received == 0) {
            fail("response_eof", "connector closed the connection", true);
            return;
        }
        if (received < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            fail("response_read_failed", std::strerror(errno), true);
            return;
        }

        parser.append(std::string_view(buffer, static_cast<std::size_t>(received)));
        for (;;) {
            ResponseFrame frame;
            std::string parse_error;
            const ResponseParser::Status status = parser.next(frame, parse_error);
            if (status == ResponseParser::Status::kNeedMore) {
                break;
            }
            if (status == ResponseParser::Status::kError) {
                std::lock_guard<std::mutex> lock(mu_);
                ++protocol_errors_;
                mark_connection_failed_locked(
                    "response_protocol_error", sanitize_detail(parse_error));
                return;
            }

            {
                std::lock_guard<std::mutex> lock(mu_);
                handle_response_locked(frame);
                if (stopping_ || kafka_unavailable_ || connection_failed_) {
                    return;
                }
            }
        }
    }
}

int UdsClient::connect_once(std::string& error) {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        error = std::string("socket: ") + std::strerror(errno);
        return -1;
    }

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, config_.socket_path.data(), config_.socket_path.size());
    const int result =
        ::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    if (result == 0) {
        return fd;
    }
    if (errno != EINPROGRESS && errno != EAGAIN) {
        error = std::string("connect: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }

    pollfd descriptor{};
    descriptor.fd = fd;
    descriptor.events = POLLOUT;
    int poll_result = 0;
    do {
        poll_result = ::poll(&descriptor, 1, config_.connect_timeout_ms);
    } while (poll_result < 0 && errno == EINTR);
    if (poll_result == 0) {
        error = "connect timed out";
        ::close(fd);
        return -1;
    }
    if (poll_result < 0) {
        error = std::string("connect poll: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    int socket_error = 0;
    socklen_t length = sizeof(socket_error);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &length) != 0) {
        error = std::string("getsockopt: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    if (socket_error != 0) {
        error = std::string("connect: ") + std::strerror(socket_error);
        ::close(fd);
        return -1;
    }
    return fd;
}

bool UdsClient::write_all(int fd, const std::string& bytes, std::string& error,
                          std::size_t& partial_bytes) {
    partial_bytes = 0;
    std::size_t offset = 0;
    auto last_progress = Clock::now();
    while (offset < bytes.size()) {
        const ssize_t sent =
            ::send(fd, bytes.data() + offset, bytes.size() - offset, MSG_NOSIGNAL);
        if (sent > 0) {
            offset += static_cast<std::size_t>(sent);
            last_progress = Clock::now();
            continue;
        }
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (Clock::now() - last_progress >= milliseconds(config_.write_stall_timeout_ms)) {
                error = "send stalled";
                partial_bytes = offset;
                return false;
            }
            pollfd descriptor{};
            descriptor.fd = fd;
            descriptor.events = POLLOUT;
            const int poll_result = ::poll(&descriptor, 1, 200);
            if (poll_result < 0 && errno == EINTR) {
                continue;
            }
            if (poll_result < 0) {
                error = std::string("send poll: ") + std::strerror(errno);
                partial_bytes = offset;
                return false;
            }
            if (poll_result > 0 &&
                (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                error = "send poll: connection error";
                partial_bytes = offset;
                return false;
            }
            continue;
        }
        error = std::string("send: ") + std::strerror(errno);
        partial_bytes = offset;
        return false;
    }
    return true;
}

void UdsClient::teardown_connection(bool requeue_unacked) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }
    if (reader_.joinable()) {
        reader_.join();
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    connected_ = false;
    if (requeue_unacked && !kafka_unavailable_ && !stopping_) {
        requeue_unacked_locked();
    }
    connection_failed_ = false;
    queue_audit_locked("disconnect", stats_detail_locked());
    cv_.notify_all();
}

void UdsClient::requeue_unacked_locked() {
    std::vector<std::pair<std::uint64_t, std::string>> frames;
    frames.reserve(inflight_.size() + 1U);
    for (auto& entry : inflight_) {
        frames.emplace_back(entry.first, std::move(entry.second));
    }
    inflight_.clear();
    inflight_bytes_ = 0;
    if (backpressure_) {
        frames.emplace_back(backpressure_->seq, std::move(backpressure_->payload));
        backpressure_.reset();
    }
    std::sort(frames.begin(), frames.end(),
              [](const auto& left, const auto& right) { return left.first < right.first; });
    // Unacked frames are logically older than anything already in resend_
    // (resend_ only holds payloads that had not been sent yet), so insert
    // them at the front to keep the original per-stream order.
    std::deque<std::string> requeued;
    for (auto& frame : frames) {
        requeued.push_back(std::move(frame.second));
        ++requeued_frames_;
    }
    resend_.insert(resend_.begin(), std::make_move_iterator(requeued.begin()),
                   std::make_move_iterator(requeued.end()));
}

void UdsClient::handle_response_locked(const ResponseFrame& frame) {
    if (stopping_) {
        return;
    }
    if (!epoch_set_) {
        epoch_set_ = true;
        epoch_ = frame.epoch;
    } else if (frame.epoch != epoch_) {
        ++protocol_errors_;
        mark_connection_failed_locked(
            "epoch_mismatch", "epoch=" + std::to_string(frame.epoch) +
                                  " expected=" + std::to_string(epoch_));
        return;
    }

    if (frame.type == kFrameTypeAck) {
        if (frame.seq == 0 || frame.seq > last_sent_seq_) {
            ++protocol_errors_;
            mark_connection_failed_locked(
                "ack_seq_invalid", "seq=" + std::to_string(frame.seq) +
                                       " last_sent=" + std::to_string(last_sent_seq_));
            return;
        }
        if (frame.seq <= highest_acked_) {
            return;
        }
        std::uint64_t acked = 0;
        auto it = inflight_.begin();
        while (it != inflight_.end() && it->first <= frame.seq) {
            inflight_bytes_ -= it->second.size();
            it = inflight_.erase(it);
            ++acked;
        }
        if (backpressure_ && backpressure_->seq <= frame.seq) {
            // A cumulative ACK for the retried seq means the connector
            // actually accepted it; do not replay it later.
            backpressure_.reset();
        }
        highest_acked_ = frame.seq;
        acked_frames_ += acked;
        backpressure_delay_ms_ = config_.reconnect_initial_ms;
        cv_.notify_all();
        return;
    }

    if (frame.seq != 0 && frame.seq > last_sent_seq_) {
        ++protocol_errors_;
        mark_connection_failed_locked(
            "error_seq_invalid", "seq=" + std::to_string(frame.seq) +
                                     " last_sent=" + std::to_string(last_sent_seq_));
        return;
    }

    switch (frame.code) {
        case ErrorCode::kKafkaUnavailable:
            enter_kafka_unavailable_locked(frame.seq, frame.message);
            return;

        case ErrorCode::kConnectorStopping:
            ++connector_stopping_events_;
            mark_connection_failed_locked("connector_stopping",
                                          sanitize_detail(frame.message));
            return;

        case ErrorCode::kBackpressure: {
            // Same-seq retry is only valid when no later frame was sent;
            // otherwise the connector would see a non-monotonic seq.
            if (frame.seq == 0 || frame.seq != last_sent_seq_) {
                mark_connection_failed_locked(
                    "backpressure_inflight",
                    "seq=" + std::to_string(frame.seq) +
                        " last_sent=" + std::to_string(last_sent_seq_));
                return;
            }
            auto it = inflight_.find(frame.seq);
            if (it == inflight_.end()) {
                ++protocol_errors_;
                mark_connection_failed_locked(
                    "backpressure_unknown_seq", "seq=" + std::to_string(frame.seq));
                return;
            }
            PendingFrame pending;
            pending.seq = frame.seq;
            pending.payload = std::move(it->second);
            inflight_bytes_ -= pending.payload.size();
            inflight_.erase(it);
            pending.due = Clock::now() + milliseconds(backpressure_delay_ms_);
            const int retry_in_ms = backpressure_delay_ms_;
            backpressure_delay_ms_ =
                std::min(backpressure_delay_ms_ * 2, config_.reconnect_max_ms);
            backpressure_ = std::move(pending);
            queue_audit_locked("backpressure",
                               "seq=" + std::to_string(frame.seq) +
                                   " retry_in_ms=" + std::to_string(retry_in_ms));
            cv_.notify_all();
            return;
        }

        case ErrorCode::kInternal:
            mark_connection_failed_locked("internal_error", sanitize_detail(frame.message));
            return;

        case ErrorCode::kProtocol:
            ++protocol_errors_;
            mark_connection_failed_locked("response_protocol_error",
                                          sanitize_detail(frame.message));
            return;

        case ErrorCode::kOk:
            return;
    }
}

void UdsClient::mark_connection_failed_locked(const std::string& event,
                                              const std::string& detail) {
    if (stopping_) {
        return;
    }
    if (!connection_failed_) {
        connection_failed_ = true;
        queue_audit_locked(event, detail);
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
        cv_.notify_all();
    }
}

void UdsClient::enter_kafka_unavailable_locked(std::uint64_t seq,
                                               const std::string& message) {
    const bool first_entry = !kafka_unavailable_;
    kafka_unavailable_ = true;
    ++kafka_unavailable_events_;

    std::uint64_t dropped = 0;
    std::string discarded;
    while (queue_.pop(discarded)) {
        ++dropped;
    }
    dropped += static_cast<std::uint64_t>(inflight_.size());
    inflight_.clear();
    inflight_bytes_ = 0;
    if (backpressure_) {
        backpressure_.reset();
        ++dropped;
    }
    dropped += static_cast<std::uint64_t>(resend_.size());
    resend_.clear();
    dropped_c_state_ += dropped;

    if (first_entry) {
        // Capture the state-file stamp on the sender thread, outside mu_.
        // stat() on the caller's thread here would run under mu_ (enqueue()).
        c_entry_stamp_ = FileStamp{};
        c_entry_wall_ns_ = 0;
        c_entry_stamp_pending_ = true;
    }
    connection_failed_ = true;
    queue_audit_locked(
        "kafka_unavailable", "seq=" + std::to_string(seq) +
                                 " dropped=" + std::to_string(dropped) +
                                 " message=" + sanitize_detail(message) + " " +
                                 stats_detail_locked());
    if (fd_ >= 0) {
        ::shutdown(fd_, SHUT_RDWR);
    }
    cv_.notify_all();
}

UdsClient::FileStamp UdsClient::stat_state_file() const {
    FileStamp stamp;
    if (config_.state_file.empty()) {
        return stamp;
    }
    if (config_.state_stat_hook) {
        std::int64_t mtime_ns = 0;
        if (config_.state_stat_hook(config_.state_file, mtime_ns)) {
            stamp.valid = true;
            stamp.mtime_ns = mtime_ns;
        }
        return stamp;
    }
    struct stat info {};
    if (::stat(config_.state_file.c_str(), &info) != 0) {
        return stamp;
    }
    stamp.valid = true;
#if defined(__APPLE__)
    stamp.mtime_ns = static_cast<std::int64_t>(info.st_mtimespec.tv_sec) * 1000000000LL +
                     static_cast<std::int64_t>(info.st_mtimespec.tv_nsec);
#else
    stamp.mtime_ns = static_cast<std::int64_t>(info.st_mtim.tv_sec) * 1000000000LL +
                     static_cast<std::int64_t>(info.st_mtim.tv_nsec);
#endif
    return stamp;
}

bool UdsClient::read_state_file(std::string& out) const {
    if (config_.state_file.empty()) {
        return false;
    }
    std::ifstream input(config_.state_file, std::ios::binary);
    if (!input) {
        return false;
    }
    out.assign(64U * 1024U, '\0');
    input.read(out.data(), static_cast<std::streamsize>(out.size()));
    const std::streamsize read_bytes = input.gcount();
    if (read_bytes <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<std::size_t>(read_bytes));
    return true;
}

void UdsClient::capture_c_entry_stamp() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!kafka_unavailable_ || !c_entry_stamp_pending_) {
            return;
        }
    }
    // Filesystem access happens here, on the sender thread and outside mu_.
    const FileStamp stamp = stat_state_file();
    const std::int64_t wall_ns = wall_clock_ns();
    std::lock_guard<std::mutex> lock(mu_);
    if (kafka_unavailable_ && c_entry_stamp_pending_) {
        c_entry_stamp_ = stamp;
        c_entry_wall_ns_ = wall_ns;
        c_entry_stamp_pending_ = false;
    }
}

bool UdsClient::check_state_recovery() {
    FileStamp entry_stamp;
    std::int64_t entry_wall_ns = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!kafka_unavailable_ || c_entry_stamp_pending_) {
            return false;
        }
        entry_stamp = c_entry_stamp_;
        entry_wall_ns = c_entry_wall_ns_;
    }
    if (config_.state_file.empty()) {
        return false;
    }
    const FileStamp now = stat_state_file();
    if (!now.valid) {
        return false;
    }
    if (entry_stamp.valid) {
        if (now.mtime_ns <= entry_stamp.mtime_ns) {
            return false;
        }
    } else if (now.mtime_ns < entry_wall_ns - 2000000000LL) {
        return false;
    }

    std::string text;
    if (!read_state_file(text)) {
        return false;
    }
    std::string state;
    if (!json_string_field(text, "state", state)) {
        return false;
    }
    return state == "A";
}

void UdsClient::queue_audit_locked(const std::string& event, const std::string& detail) {
    if (audit_outbox_.size() >= audit_outbox_limit_) {
        ++audit_dropped_;
        return;
    }
    std::string line = "stream=" + config_.stream + " event=" + event;
    if (!detail.empty()) {
        line.push_back(' ');
        line += sanitize_detail(detail, 512);
    }
    audit_outbox_.push_back(std::move(line));
}

void UdsClient::flush_audits() {
    std::deque<std::string> lines;
    {
        std::lock_guard<std::mutex> lock(mu_);
        lines.swap(audit_outbox_);
    }
    if (lines.empty()) {
        return;
    }
    std::lock_guard<std::mutex> audit_lock(audit_mu_);
    if (!audit_sink_) {
        return;
    }
    for (const std::string& line : lines) {
        audit_sink_(line);
    }
}

std::string UdsClient::stats_detail_locked() const {
    std::string detail;
    detail.reserve(320);
    detail += "state=";
    detail += kafka_unavailable_ ? "C" : (connected_ ? "A" : "B");
    detail += " queue=" + std::to_string(queue_.count()) + "/" +
              std::to_string(queue_.max_count());
    detail += " queue_bytes=" + std::to_string(queue_.bytes()) + "/" +
              std::to_string(queue_.max_bytes());
    detail += " inflight=" + std::to_string(inflight_.size()) + "/" +
              std::to_string(config_.max_inflight_frames);
    detail += " inflight_bytes=" + std::to_string(inflight_bytes_);
    detail += " enqueued=" + std::to_string(queue_.enqueued());
    detail += " sent=" + std::to_string(sent_frames_);
    detail += " acked=" + std::to_string(acked_frames_);
    detail += " dropped_queue=" + std::to_string(queue_.dropped_count());
    detail += " dropped_queue_bytes=" + std::to_string(queue_.dropped_bytes());
    detail += " dropped_c=" + std::to_string(dropped_c_state_);
    detail += " dropped_finish=" + std::to_string(dropped_finish_);
    detail += " dropped_invalid=" + std::to_string(dropped_invalid_);
    detail += " dropped_oversize=" + std::to_string(dropped_oversize_);
    detail += " connects=" + std::to_string(connects_);
    detail += " connect_failures=" + std::to_string(connect_failures_);
    detail += " backpressure_retries=" + std::to_string(backpressure_retries_);
    detail += " protocol_errors=" + std::to_string(protocol_errors_);
    detail += " c_events=" + std::to_string(kafka_unavailable_events_);
    detail += " c_recoveries=" + std::to_string(recovery_events_);
    detail += " stopping_events=" + std::to_string(connector_stopping_events_);
    detail += " half_frames=" + std::to_string(half_frames_);
    detail += " requeued=" + std::to_string(requeued_frames_);
    detail += " audit_dropped=" + std::to_string(audit_dropped_);
    return detail;
}

void UdsClient::count_shutdown_drops_locked() {
    std::uint64_t left = static_cast<std::uint64_t>(queue_.count());
    std::string discarded;
    while (queue_.pop(discarded)) {
    }
    left += static_cast<std::uint64_t>(inflight_.size());
    inflight_.clear();
    inflight_bytes_ = 0;
    left += static_cast<std::uint64_t>(resend_.size());
    resend_.clear();
    if (backpressure_) {
        backpressure_.reset();
        ++left;
    }
    dropped_finish_ += left;
}

}  // namespace writer
}  // namespace probe
