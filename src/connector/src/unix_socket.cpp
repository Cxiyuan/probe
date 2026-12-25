#include "unix_socket.hpp"

#include <cerrno>
#include <cstring>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <filesystem>
#include <system_error>

namespace probe {
namespace connector {
namespace internal {

bool ensure_socket_parent(const std::string& path, std::string& error) {
    const std::filesystem::path socket_path(path);
    const std::filesystem::path parent = socket_path.parent_path();
    if (parent.empty()) {
        error = "socket path must be absolute: " + path;
        return false;
    }
    std::error_code ec;
    if (!std::filesystem::exists(parent, ec)) {
        if (!std::filesystem::create_directories(parent, ec) || ec) {
            error = "cannot create socket directory " + parent.string() + ": " + ec.message();
            return false;
        }
        std::filesystem::permissions(parent,
                                     std::filesystem::perms::owner_all |
                                         std::filesystem::perms::group_read |
                                         std::filesystem::perms::group_exec |
                                         std::filesystem::perms::others_read |
                                         std::filesystem::perms::others_exec,
                                     std::filesystem::perm_options::replace, ec);
        if (ec) {
            error = "cannot set socket directory permissions " + parent.string() + ": " +
                    ec.message();
            return false;
        }
    }
    if (!std::filesystem::is_directory(parent, ec)) {
        error = "socket parent is not a directory: " + parent.string();
        return false;
    }
    return true;
}

UnixListener::~UnixListener() {
    close();
}

bool UnixListener::open(const std::string& path, std::string& error) {
    close();
    sockaddr_un address{};
    if (path.empty() || path.size() >= sizeof(address.sun_path)) {
        error = "socket path is empty or too long (max " +
                std::to_string(sizeof(address.sun_path) - 1) + " bytes)";
        return false;
    }
    if (!ensure_socket_parent(path, error)) {
        return false;
    }

    struct stat status {};
    if (::lstat(path.c_str(), &status) == 0) {
        if (!S_ISSOCK(status.st_mode)) {
            error = "refusing to replace non-socket path: " + path;
            return false;
        }
        if (::unlink(path.c_str()) != 0 && errno != ENOENT) {
            error = "cannot unlink stale socket " + path + ": " + std::strerror(errno);
            return false;
        }
    } else if (errno != ENOENT) {
        error = "cannot stat socket path " + path + ": " + std::strerror(errno);
        return false;
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        error = std::string("cannot create unix socket: ") + std::strerror(errno);
        return false;
    }
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.data(), path.size());
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        const std::string detail = std::strerror(errno);
        ::close(fd);
        error = "cannot bind " + path + ": " + detail;
        return false;
    }
    if (::listen(fd, 64) != 0) {
        const std::string detail = std::strerror(errno);
        ::close(fd);
        ::unlink(path.c_str());
        error = "cannot listen on " + path + ": " + detail;
        return false;
    }
    // 数据/控制面 socket 只允许 owner/group 访问；部署需保证 writer/suricata 同组。
    (void)::chmod(path.c_str(), 0660);
    fd_ = fd;
    path_ = path;
    return true;
}

void UnixListener::close() noexcept {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    if (!path_.empty()) {
        ::unlink(path_.c_str());
        path_.clear();
    }
}

int UnixListener::accept_one(int timeout_ms, std::string& error) {
    error.clear();
    if (fd_ < 0) {
        error = "listener is not open";
        return -1;
    }
    pollfd descriptor{};
    descriptor.fd = fd_;
    descriptor.events = POLLIN;
    const int ready = ::poll(&descriptor, 1, timeout_ms);
    if (ready < 0) {
        if (errno == EINTR) {
            return -1;
        }
        error = std::string("poll failed: ") + std::strerror(errno);
        return -1;
    }
    if (ready == 0) {
        return -1;
    }
    const int client = ::accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
    if (client < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            return -1;
        }
        error = std::string("accept failed: ") + std::strerror(errno);
        return -1;
    }
    return client;
}

bool send_all(int fd, const char* data, std::size_t size) noexcept {
    std::size_t offset = 0;
    while (offset < size) {
        const ssize_t sent = ::send(fd, data + offset, size - offset, MSG_NOSIGNAL);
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

void set_send_timeout(int fd, int milliseconds) noexcept {
    timeval timeout{};
    timeout.tv_sec = milliseconds / 1000;
    timeout.tv_usec = static_cast<suseconds_t>((milliseconds % 1000) * 1000);
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
}

long read_some(int fd, void* buffer, std::size_t size) noexcept {
    for (;;) {
        const ssize_t received = ::recv(fd, buffer, size, 0);
        if (received >= 0) {
            return static_cast<long>(received);
        }
        if (errno != EINTR) {
            return -1;
        }
    }
}

}  // namespace internal
}  // namespace connector
}  // namespace probe
