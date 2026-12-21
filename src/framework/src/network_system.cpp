#include "probe/network.hpp"

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

extern char** environ;

namespace probe {
namespace {

constexpr int kIpCommandTimeoutMs = 5000;

bool valid_ifname(const std::string& ifname) {
    return !ifname.empty() && ifname != "." && ifname != ".." &&
           ifname.find('/') == std::string::npos && ifname.find('\0') == std::string::npos;
}

std::string read_text_file(const std::filesystem::path& path) {
    std::ifstream input(path);
    if (!input) {
        return {};
    }
    std::string text;
    std::getline(input, text);
    while (!text.empty() &&
           (text.back() == '\n' || text.back() == '\r' || text.back() == ' ' || text.back() == '\t')) {
        text.pop_back();
    }
    return text;
}

bool parse_uint(const std::string& text, std::uint64_t& out) {
    if (text.empty()) {
        return false;
    }
    std::uint64_t value = 0;
    const char* begin = text.data();
    const char* end = begin + text.size();
    const auto result = std::from_chars(begin, end, value);
    if (result.ec != std::errc() || result.ptr != end) {
        return false;
    }
    out = value;
    return true;
}

bool flags_have_up(const std::string& text) {
    std::string_view digits(text);
    if (digits.size() > 2 && digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X')) {
        digits.remove_prefix(2);
    }
    if (digits.empty()) {
        return false;
    }
    std::uint64_t flags = 0;
    const auto result = std::from_chars(digits.data(), digits.data() + digits.size(), flags, 16);
    if (result.ec != std::errc() || result.ptr != digits.data() + digits.size()) {
        return false;
    }
    return (flags & IFF_UP) != 0;
}

std::string ascii_lower(std::string text) {
    for (char& c : text) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return text;
}

bool contains(const std::string& haystack, std::string_view needle) {
    return haystack.find(needle) != std::string::npos;
}

struct CommandOutcome {
    bool spawned = false;
    bool timed_out = false;
    bool wait_failed = false;
    int exit_code = -1;
    int spawn_error = 0;
    std::string output;
};

CommandOutcome run_command(const std::vector<std::string>& arguments, int timeout_ms) {
    CommandOutcome outcome;
    if (arguments.empty()) {
        outcome.spawn_error = EINVAL;
        return outcome;
    }

    int pipe_fds[2] = {-1, -1};
    if (::pipe(pipe_fds) != 0) {
        outcome.spawn_error = errno;
        return outcome;
    }

    posix_spawn_file_actions_t actions;
    const int init_result = ::posix_spawn_file_actions_init(&actions);
    if (init_result != 0) {
        ::close(pipe_fds[0]);
        ::close(pipe_fds[1]);
        outcome.spawn_error = init_result;
        return outcome;
    }
    ::posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDOUT_FILENO);
    ::posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDERR_FILENO);
    ::posix_spawn_file_actions_addclose(&actions, pipe_fds[0]);
    ::posix_spawn_file_actions_addclose(&actions, pipe_fds[1]);

    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (const auto& argument : arguments) {
        argv.push_back(const_cast<char*>(argument.c_str()));
    }
    argv.push_back(nullptr);

    pid_t pid = -1;
    const int spawn_result = ::posix_spawnp(&pid, arguments.front().c_str(), &actions, nullptr,
                                            argv.data(), environ);
    ::posix_spawn_file_actions_destroy(&actions);
    ::close(pipe_fds[1]);

    if (spawn_result != 0) {
        outcome.spawn_error = spawn_result;
        ::close(pipe_fds[0]);
        return outcome;
    }
    outcome.spawned = true;

    bool pipe_eof = false;
    const auto drain_output = [&]() {
        for (;;) {
            pollfd descriptor{};
            descriptor.fd = pipe_fds[0];
            descriptor.events = POLLIN;
            const int ready = ::poll(&descriptor, 1, 0);
            if (ready <= 0) {
                return;
            }
            char buffer[4096];
            const ssize_t received = ::read(pipe_fds[0], buffer, sizeof(buffer));
            if (received > 0) {
                if (outcome.output.size() < 16384) {
                    const auto room = 16384 - outcome.output.size();
                    outcome.output.append(
                        buffer, std::min<std::size_t>(room, static_cast<std::size_t>(received)));
                }
                continue;
            }
            if (received == 0) {
                pipe_eof = true;
                return;
            }
            if (errno == EINTR) {
                continue;
            }
            return;
        }
    };

    int status = 0;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        drain_output();
        const pid_t waited = ::waitpid(pid, &status, WNOHANG);
        if (waited == pid) {
            break;
        }
        if (waited < 0) {
            if (errno == EINTR) {
                continue;
            }
            const int wait_error = errno;
            ::kill(pid, SIGKILL);
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            }
            outcome.spawn_error = wait_error;
            outcome.wait_failed = true;
            break;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            ::kill(pid, SIGKILL);
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            }
            outcome.timed_out = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    outcome.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;

    for (int attempt = 0; attempt < 100 && !pipe_eof; ++attempt) {
        drain_output();
        if (!pipe_eof) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    ::close(pipe_fds[0]);
    return outcome;
}

VethOpResult classify_ip_result(const CommandOutcome& outcome, const char* action) {
    if (!outcome.spawned) {
        if (outcome.spawn_error == ENOENT) {
            return VethOpResult::failure(VethOpStatus::kUnsupported, "ip command not found");
        }
        return VethOpResult::failure(
            VethOpStatus::kIoError,
            std::string(action) + " failed to spawn: " + std::strerror(outcome.spawn_error));
    }
    if (outcome.timed_out) {
        return VethOpResult::failure(VethOpStatus::kIoError,
                                     std::string(action) + " timed out");
    }
    if (outcome.wait_failed) {
        return VethOpResult::failure(
            VethOpStatus::kIoError,
            std::string(action) + " wait failed: " + std::strerror(outcome.spawn_error));
    }
    if (outcome.exit_code == 0) {
        return VethOpResult::success();
    }

    const std::string output = ascii_lower(outcome.output);
    if (contains(output, "operation not permitted") || contains(output, "permission denied")) {
        return VethOpResult::failure(VethOpStatus::kPermissionDenied,
                                     std::string(action) + ": " + outcome.output);
    }
    if (contains(output, "file exists") || contains(output, "already exists")) {
        return VethOpResult::failure(VethOpStatus::kNameConflict,
                                     std::string(action) + ": " + outcome.output);
    }
    if (contains(output, "not supported") || contains(output, "operation not supported")) {
        return VethOpResult::failure(VethOpStatus::kUnsupported,
                                     std::string(action) + ": " + outcome.output);
    }
    return VethOpResult::failure(
        VethOpStatus::kIoError,
        std::string(action) + " failed (exit " + std::to_string(outcome.exit_code) + "): " +
            outcome.output);
}

class PacketSocket final : public IPacketSocket {
public:
    explicit PacketSocket(int fd) : fd_(fd) {}

    ~PacketSocket() override { close(); }

    OpResult bind(std::uint32_t ifindex, std::uint16_t ethertype, bool promiscuous) override {
        if (fd_ < 0) {
            return OpResult::failure(OpStatus::kInternal, "packet socket is closed");
        }

        address_ = sockaddr_ll{};
        address_.sll_family = AF_PACKET;
        address_.sll_protocol = htons(ethertype);
        address_.sll_ifindex = static_cast<int>(ifindex);
        if (::bind(fd_, reinterpret_cast<const sockaddr*>(&address_), sizeof(address_)) < 0) {
            return OpResult::failure(OpStatus::kStorageError,
                                     std::string("bind packet socket: ") + std::strerror(errno));
        }
        bound_ = true;

        if (promiscuous && ifindex != 0) {
            packet_mreq request{};
            request.mr_ifindex = static_cast<int>(ifindex);
            request.mr_type = PACKET_MR_PROMISC;
            if (::setsockopt(fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &request, sizeof(request)) <
                0) {
                return OpResult::failure(
                    OpStatus::kStorageError,
                    std::string("enable promiscuous mode: ") + std::strerror(errno));
            }
        }
        return OpResult::success();
    }

    RxStatus receive(std::uint8_t* buffer, std::size_t capacity, RxInfo& out,
                     int timeout_ms) override {
        if (fd_ < 0) {
            return RxStatus::kError;
        }
        for (;;) {
            pollfd descriptor{};
            descriptor.fd = fd_;
            descriptor.events = POLLIN;
            const int ready = ::poll(&descriptor, 1, timeout_ms);
            if (ready == 0) {
                return RxStatus::kTimeout;
            }
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return RxStatus::kError;
            }
            if ((descriptor.revents & POLLIN) == 0) {
                return RxStatus::kError;
            }

            sockaddr_ll source{};
            socklen_t source_length = sizeof(source);
            const ssize_t received =
                ::recvfrom(fd_, buffer, capacity, MSG_TRUNC,
                           reinterpret_cast<sockaddr*>(&source), &source_length);
            if (received < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                return RxStatus::kError;
            }

            const auto total = static_cast<std::size_t>(received);
            out.length = total < capacity ? total : capacity;
            out.ifindex = static_cast<std::uint32_t>(source.sll_ifindex);
            out.pkttype = static_cast<std::int32_t>(source.sll_pkttype);
            out.truncated = total > capacity;
            return RxStatus::kFrame;
        }
    }

    SendOutcome send(const std::uint8_t* data, std::size_t length) override {
        SendOutcome outcome;
        if (fd_ < 0 || !bound_) {
            outcome.status = SendStatus::kLinkError;
            outcome.error_code = EBADF;
            return outcome;
        }

        const ssize_t sent = ::sendto(fd_, data, length, MSG_DONTWAIT,
                                      reinterpret_cast<const sockaddr*>(&address_),
                                      sizeof(address_));
        if (sent < 0) {
            outcome.error_code = errno;
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
                outcome.status = SendStatus::kWouldBlock;
            } else if (errno == EMSGSIZE) {
                outcome.status = SendStatus::kPayloadTooLarge;
            } else {
                outcome.status = SendStatus::kLinkError;
            }
            return outcome;
        }
        if (static_cast<std::size_t>(sent) != length) {
            outcome.status = SendStatus::kLinkError;
            outcome.error_code = EIO;
            return outcome;
        }
        outcome.status = SendStatus::kOk;
        return outcome;
    }

    void close() override {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        bound_ = false;
    }

private:
    int fd_;
    bool bound_ = false;
    sockaddr_ll address_{};
};

class NetworkSystem final : public INetworkSystem {
public:
    NetworkSystem(std::string sysfs_root, ILogger& logger)
        : root_(std::move(sysfs_root)), logger_(logger) {
        const auto probe = run_command({"ip", "-V"}, 2000);
        ip_available_ = probe.spawned && !probe.timed_out && probe.exit_code == 0;
        if (!ip_available_) {
            logger_.log(LogLevel::kWarn,
                        "ip command unavailable; veth ensure will report unsupported");
        }
    }

    std::uint32_t interface_index(const std::string& ifname) override {
        if (!valid_ifname(ifname) || ifname == "any") {
            return 0;
        }
        return ::if_nametoindex(ifname.c_str());
    }

    InterfaceLink query_link(const std::string& ifname) override {
        InterfaceLink link;
        if (!valid_ifname(ifname) || ifname == "any") {
            return link;
        }

        std::error_code error;
        const auto directory = root_ / "class" / "net" / ifname;
        if (!std::filesystem::is_directory(directory, error)) {
            return link;
        }

        link.exists = true;
        link.admin_up = flags_have_up(read_text_file(directory / "flags"));
        link.carrier = read_text_file(directory / "carrier") == "1";
        std::uint64_t mtu = 0;
        if (parse_uint(read_text_file(directory / "mtu"), mtu) &&
            mtu <= std::numeric_limits<std::uint32_t>::max()) {
            link.mtu = static_cast<std::uint32_t>(mtu);
        }

        const std::uint32_t own_index = ::if_nametoindex(ifname.c_str());
        std::uint64_t peer_index = 0;
        if (own_index != 0 && parse_uint(read_text_file(directory / "iflink"), peer_index) &&
            peer_index != 0 && peer_index != own_index &&
            peer_index <= std::numeric_limits<unsigned int>::max()) {
            char name[IF_NAMESIZE] = {};
            if (::if_indextoname(static_cast<unsigned int>(peer_index), name) != nullptr) {
                link.peer_resolved = true;
                link.peer_name = name;
            }
        }
        return link;
    }

    std::uint32_t interface_mtu(const std::string& ifname) override {
        return query_link(ifname).mtu;
    }

    std::vector<std::string> list_interfaces() override {
        std::vector<std::string> names;
        std::error_code error;
        const auto directory = root_ / "class" / "net";
        if (!std::filesystem::is_directory(directory, error)) {
            return names;
        }
        std::filesystem::directory_iterator iterator(directory, error);
        const std::filesystem::directory_iterator end;
        while (!error && iterator != end) {
            names.push_back(iterator->path().filename().string());
            iterator.increment(error);
        }
        std::sort(names.begin(), names.end());
        return names;
    }

    std::unique_ptr<IPacketSocket> open_packet_socket(std::string& error) override {
        const int fd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        if (fd < 0) {
            error = std::string("socket(AF_PACKET): ") + std::strerror(errno);
            return nullptr;
        }
        return std::make_unique<PacketSocket>(fd);
    }

    VethOpResult create_veth_pair(const std::string& local, const std::string& peer) override {
        if (!valid_ifname(local) || !valid_ifname(peer)) {
            return VethOpResult::failure(VethOpStatus::kIoError, "invalid interface name");
        }
        if (!ip_available_) {
            return VethOpResult::failure(VethOpStatus::kUnsupported, "ip command unavailable");
        }
        return classify_ip_result(
            run_command({"ip", "link", "add", local, "type", "veth", "peer", "name", peer},
                        kIpCommandTimeoutMs),
            "create veth pair");
    }

    VethOpResult set_mtu(const std::string& ifname, std::uint32_t mtu) override {
        if (!valid_ifname(ifname) || mtu == 0) {
            return VethOpResult::failure(VethOpStatus::kIoError, "invalid interface name or MTU");
        }
        if (!ip_available_) {
            return VethOpResult::failure(VethOpStatus::kUnsupported, "ip command unavailable");
        }
        return classify_ip_result(run_command({"ip", "link", "set", "dev", ifname, "mtu",
                                               std::to_string(mtu)},
                                              kIpCommandTimeoutMs),
                                  "set interface MTU");
    }

    VethOpResult set_up(const std::string& ifname) override {
        if (!valid_ifname(ifname)) {
            return VethOpResult::failure(VethOpStatus::kIoError, "invalid interface name");
        }
        if (!ip_available_) {
            return VethOpResult::failure(VethOpStatus::kUnsupported, "ip command unavailable");
        }
        return classify_ip_result(
            run_command({"ip", "link", "set", "dev", ifname, "up"}, kIpCommandTimeoutMs),
            "set interface up");
    }

private:
    std::filesystem::path root_;
    ILogger& logger_;
    bool ip_available_ = false;
};

}  // namespace

std::unique_ptr<INetworkSystem> create_network_system(const std::string& sysfs_root,
                                                      ILogger& logger, std::string& error) {
    if (sysfs_root.empty()) {
        error = "platform.sysfs_root must not be empty";
        return nullptr;
    }
    return std::make_unique<NetworkSystem>(sysfs_root, logger);
}

}  // namespace probe
