// Minimal dependency-free helpers for the SPK-01 writer core tests.
// Runs on Linux CI; uses a real AF_UNIX listener so UdsClient's sender and
// reader threads exercise the same syscalls as they do against probe-connector.

#pragma once

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

namespace test {

class Failure : public std::runtime_error {
public:
    explicit Failure(const std::string& message) : std::runtime_error(message) {}
};

using TestFn = void (*)();

struct TestCase {
    std::string name;
    TestFn fn = nullptr;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> tests;
    return tests;
}

struct Registrar {
    Registrar(std::string name, TestFn fn) {
        registry().push_back(TestCase{std::move(name), fn});
    }
};

#define TEST_CASE(name)                                                          \
    static void name();                                                          \
    [[maybe_unused]] static ::test::Registrar name##_registrar(#name, &name);    \
    static void name()

inline void require(bool condition, const std::string& message) {
    if (!condition) {
        throw Failure(message);
    }
}

template <typename A, typename B>
void require_eq(const A& actual, const B& expected, const std::string& what) {
    if (!(actual == expected)) {
        throw Failure(what);
    }
}

inline void sleep_ms(int ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

inline void wait_for(const std::function<bool()>& predicate, int timeout_ms,
                     const std::string& what) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) {
            return;
        }
        sleep_ms(5);
    }
    if (!predicate()) {
        throw Failure(what + " timed out");
    }
}

class TempDir {
public:
    TempDir() {
        char pattern[] = "/tmp/probe-writer-test-XXXXXX";
        const char* created = ::mkdtemp(pattern);
        if (created == nullptr) {
            throw Failure(std::string("mkdtemp failed: ") + std::strerror(errno));
        }
        path_ = created;
    }
    ~TempDir() {
        if (!path_.empty()) {
            std::error_code error;
            std::filesystem::remove_all(path_, error);
        }
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    const std::string& path() const { return path_; }

private:
    std::string path_;
};

inline void write_be16(std::string& out, std::uint16_t value) {
    out.push_back(static_cast<char>((value >> 8) & 0xffU));
    out.push_back(static_cast<char>(value & 0xffU));
}

inline void write_be32(std::string& out, std::uint32_t value) {
    out.push_back(static_cast<char>((value >> 24) & 0xffU));
    out.push_back(static_cast<char>((value >> 16) & 0xffU));
    out.push_back(static_cast<char>((value >> 8) & 0xffU));
    out.push_back(static_cast<char>(value & 0xffU));
}

inline void write_be64(std::string& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((value >> static_cast<unsigned>(shift)) & 0xffU));
    }
}

inline std::uint16_t read_be16(const char* data) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(static_cast<unsigned char>(data[0])) << 8) |
        static_cast<std::uint16_t>(static_cast<unsigned char>(data[1])));
}

inline std::uint32_t read_be32(const char* data) {
    return (static_cast<std::uint32_t>(static_cast<unsigned char>(data[0])) << 24) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[1])) << 16) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[2])) << 8) |
           static_cast<std::uint32_t>(static_cast<unsigned char>(data[3]));
}

inline std::uint64_t read_be64(const char* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) | static_cast<std::uint64_t>(static_cast<unsigned char>(data[i]));
    }
    return value;
}

inline std::string read_exact(int fd, std::size_t size) {
    std::string out(size, '\0');
    std::size_t offset = 0;
    while (offset < size) {
        const ssize_t got = ::recv(fd, out.data() + offset, size - offset, 0);
        if (got == 0) {
            throw Failure("unexpected EOF while reading (wanted " + std::to_string(size) +
                          " bytes, got " + std::to_string(offset) + ")");
        }
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw Failure(std::string("recv failed: ") + std::strerror(errno));
        }
        offset += static_cast<std::size_t>(got);
    }
    return out;
}

inline void send_all(int fd, const std::string& bytes) {
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const ssize_t sent = ::send(fd, bytes.data() + offset, bytes.size() - offset, 0);
        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw Failure(std::string("send failed: ") + std::strerror(errno));
        }
        offset += static_cast<std::size_t>(sent);
    }
}

// Keeps a final test connection open until the client closes it at finish(),
// so tests do not race with an extra reconnect after the handler returns.
inline void drain_connection(int fd) {
    char buffer[512];
    for (;;) {
        const ssize_t got = ::recv(fd, buffer, sizeof(buffer), 0);
        if (got > 0) {
            continue;
        }
        if (got < 0 && errno == EINTR) {
            continue;
        }
        return;
    }
}

struct Request {
    std::uint64_t seq = 0;
    std::string stream;
    std::string payload;
};

constexpr std::uint8_t kTypeData = 0x01;
constexpr std::uint8_t kTypeAck = 0x02;
constexpr std::uint8_t kTypeError = 0x03;

constexpr std::uint16_t kOk = 0;
constexpr std::uint16_t kKafkaUnavailable = 1;
constexpr std::uint16_t kBackpressure = 2;
constexpr std::uint16_t kInternal = 3;
constexpr std::uint16_t kProtocol = 4;
constexpr std::uint16_t kConnectorStopping = 5;

inline Request read_request(int fd) {
    const std::string length_bytes = read_exact(fd, 4);
    const std::uint32_t length = read_be32(length_bytes.data());
    require(length >= 18, "request frame length below minimum: " + std::to_string(length));
    require(length <= 1024U * 1024U,
            "request frame length above 1 MiB: " + std::to_string(length));
    const std::string body = read_exact(fd, length);
    require(static_cast<std::uint8_t>(body[0]) == 1, "request protocol version is not 1");
    require(static_cast<std::uint8_t>(body[1]) == kTypeData, "request type is not DATA");
    Request request;
    request.seq = read_be64(body.data() + 2);
    const std::uint16_t stream_len = read_be16(body.data() + 10);
    require(stream_len >= 1 && 12U + stream_len + 4U <= body.size(),
            "request stream length out of range");
    request.stream = body.substr(12, stream_len);
    const std::uint32_t payload_len = read_be32(body.data() + 12 + stream_len);
    require(12U + stream_len + 4U + payload_len == body.size(),
            "request payload length mismatch");
    request.payload = body.substr(12U + stream_len + 4U);
    return request;
}

inline std::string make_response(std::uint8_t type, std::uint64_t seq, std::uint64_t epoch,
                                 std::uint16_t code, const std::string& message = "") {
    require(message.size() <= 512, "test response message too long");
    std::string body;
    body.push_back(static_cast<char>(1));
    body.push_back(static_cast<char>(type));
    write_be64(body, seq);
    write_be64(body, epoch);
    write_be16(body, code);
    write_be16(body, static_cast<std::uint16_t>(message.size()));
    body += message;
    std::string frame;
    write_be32(frame, static_cast<std::uint32_t>(body.size()));
    frame += body;
    return frame;
}

inline void send_response(int fd, std::uint8_t type, std::uint64_t seq, std::uint64_t epoch,
                          std::uint16_t code, const std::string& message = "") {
    send_all(fd, make_response(type, seq, epoch, code, message));
}

inline void send_ack(int fd, std::uint64_t seq, std::uint64_t epoch) {
    send_response(fd, kTypeAck, seq, epoch, kOk);
}

inline void send_error(int fd, std::uint64_t seq, std::uint64_t epoch, std::uint16_t code,
                       const std::string& message) {
    send_response(fd, kTypeError, seq, epoch, code, message);
}

class FakeServer {
public:
    using Handler = std::function<void(int fd, std::size_t connection_index)>;

    FakeServer(std::string socket_path, Handler handler)
        : socket_path_(std::move(socket_path)), handler_(std::move(handler)) {
        require(socket_path_.size() < sizeof(sockaddr_un{}.sun_path),
                "test socket path too long");
        fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        require(fd_ >= 0, std::string("server socket failed: ") + std::strerror(errno));
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, socket_path_.data(), socket_path_.size());
        if (::bind(fd_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
            const std::string error = std::string("server bind failed: ") + std::strerror(errno);
            ::close(fd_);
            fd_ = -1;
            throw Failure(error);
        }
        if (::listen(fd_, 16) != 0) {
            const std::string error = std::string("server listen failed: ") + std::strerror(errno);
            ::close(fd_);
            fd_ = -1;
            throw Failure(error);
        }
    }

    ~FakeServer() { stop(); }

    FakeServer(const FakeServer&) = delete;
    FakeServer& operator=(const FakeServer&) = delete;

    void start() { thread_ = std::thread(&FakeServer::run, this); }

    void stop() {
        stop_.store(true);
        if (thread_.joinable()) {
            thread_.join();
        }
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
            ::unlink(socket_path_.c_str());
        }
    }

    bool has_error() const {
        std::lock_guard<std::mutex> lock(mu_);
        return !errors_.empty();
    }

    std::string error_text() const {
        std::lock_guard<std::mutex> lock(mu_);
        std::string joined;
        for (const std::string& error : errors_) {
            if (!joined.empty()) {
                joined += " | ";
            }
            joined += error;
        }
        return joined;
    }

    std::size_t connections() const { return connections_.load(); }

private:
    void record_error(const std::string& error) {
        std::lock_guard<std::mutex> lock(mu_);
        errors_.push_back(error);
        std::fprintf(stderr, "FakeServer(%s): %s\n", socket_path_.c_str(), error.c_str());
    }

    void run() {
        while (!stop_.load()) {
            pollfd descriptor{};
            descriptor.fd = fd_;
            descriptor.events = POLLIN;
            const int polled = ::poll(&descriptor, 1, 50);
            if (polled <= 0) {
                continue;
            }
            if ((descriptor.revents & POLLIN) == 0) {
                continue;
            }
            const int client = ::accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (client < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (stop_.load()) {
                    return;
                }
                record_error(std::string("accept failed: ") + std::strerror(errno));
                continue;
            }
            timeval timeout{};
            timeout.tv_sec = 3;
            timeout.tv_usec = 0;
            (void)::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            (void)::setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
            const std::size_t index = connections_.fetch_add(1);
            try {
                handler_(client, index);
            } catch (const std::exception& exception) {
                record_error("connection " + std::to_string(index) + ": " + exception.what());
            } catch (...) {
                record_error("connection " + std::to_string(index) + ": unknown error");
            }
            ::close(client);
        }
    }

    std::string socket_path_;
    Handler handler_;
    int fd_ = -1;
    std::atomic<bool> stop_{false};
    std::atomic<std::size_t> connections_{0};
    std::thread thread_;
    mutable std::mutex mu_;
    std::vector<std::string> errors_;
};

class AuditCapture {
public:
    std::function<void(const std::string&)> sink() {
        return [this](const std::string& line) {
            std::lock_guard<std::mutex> lock(mu_);
            lines_.push_back(line);
        };
    }

    bool contains(const std::string& needle) const {
        std::lock_guard<std::mutex> lock(mu_);
        for (const std::string& line : lines_) {
            if (line.find(needle) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    std::string joined() const {
        std::lock_guard<std::mutex> lock(mu_);
        std::string joined;
        for (const std::string& line : lines_) {
            joined += line;
            joined.push_back('\n');
        }
        return joined;
    }

private:
    mutable std::mutex mu_;
    std::vector<std::string> lines_;
};

}  // namespace test
