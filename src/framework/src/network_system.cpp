#include "probe/network.hpp"

#include <arpa/inet.h>
#include <linux/ethtool.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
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
using IoctlFn = int (*)(int, unsigned long, void*);

namespace {

IoctlFn g_ioctl_hook = nullptr;

int call_ioctl(int fd, unsigned long request, void* argument) {
    if (g_ioctl_hook != nullptr) {
        return g_ioctl_hook(fd, request, argument);
    }
    return ::ioctl(fd, request, argument);
}

constexpr int kIpCommandTimeoutMs = 5000;

bool valid_ifname(const std::string& ifname) {
    return !ifname.empty() && ifname != "." && ifname != ".." &&
           ifname.find('/') == std::string::npos && ifname.find('\0') == std::string::npos;
}

bool valid_netns_name(const std::string& name) {
    return !name.empty() && name != "." && name != ".." && name.size() <= 64 &&
           name.find('/') == std::string::npos && name.find('\0') == std::string::npos;
}

bool parse_pid(const std::string& text, std::uint64_t& out) {
    if (text.empty()) {
        return false;
    }
    std::uint64_t value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc() || result.ptr != text.data() + text.size() || value == 0 ||
        value > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
        return false;
    }
    out = value;
    return true;
}

bool netns_target_is_pid(const std::string& target) {
    std::uint64_t ignored = 0;
    return parse_pid(target, ignored);
}

bool pid_running(std::uint64_t pid) {
    if (::kill(static_cast<pid_t>(pid), 0) == 0) {
        return true;
    }
    return errno == EPERM;  // 存在但无信号权限，仍视为运行中
}

VethOpResult preflight_netns(const std::string& netns) {
    if (netns.empty()) {
        return VethOpResult::success();
    }
    std::uint64_t pid = 0;
    if (parse_pid(netns, pid)) {
        if (!pid_running(pid)) {
            return VethOpResult::failure(VethOpStatus::kNetnsUnavailable,
                                         "netns pid " + netns + " is not running");
        }
        return VethOpResult::success();
    }
    if (!valid_netns_name(netns)) {
        return VethOpResult::failure(VethOpStatus::kNetnsUnavailable,
                                     "invalid netns target: " + netns);
    }
    return VethOpResult::success();
}

// 在目标 netns 内执行 ip 子命令：
//   PID   -> nsenter -t <pid> -n -- ip <args>
//   名称  -> ip -n <name> <args>
//  空     -> ip <args>
std::vector<std::string> in_netns_command(const std::string& netns,
                                          const std::vector<std::string>& args) {
    std::vector<std::string> command;
    if (netns.empty()) {
        command = {"ip"};
    } else if (netns_target_is_pid(netns)) {
        command = {"nsenter", "-t", netns, "-n", "--", "ip"};
    } else {
        command = {"ip", "-n", netns};
    }
    command.insert(command.end(), args.begin(), args.end());
    return command;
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
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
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
    if (contains(output, "cannot open network namespace") ||
        contains(output, "cannot find netns") ||
        contains(output, "invalid netns name") ||
        contains(output, "invalid \"netns\"") ||
        contains(output, "no such process") ||
        (contains(output, "ns/net") && contains(output, "no such file or directory"))) {
        return VethOpResult::failure(VethOpStatus::kNetnsUnavailable,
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

class ScopedFd {
public:
    explicit ScopedFd(int fd) : fd_(fd) {}
    ~ScopedFd() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    int get() const noexcept { return fd_; }

private:
    int fd_;
};

bool ethtool_value_ioctl(int fd, const std::string& ifname, std::uint32_t command,
                         std::uint32_t input, std::uint32_t& output, int& error_code) {
    error_code = 0;
    if (!valid_ifname(ifname) || ifname == "any" || ifname.size() >= IFNAMSIZ) {
        error_code = EINVAL;
        return false;
    }
    ifreq request{};
    std::strncpy(request.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    ethtool_value value{};
    value.cmd = command;
    value.data = input;
    request.ifr_data = reinterpret_cast<char*>(&value);
    if (call_ioctl(fd, SIOCETHTOOL, &request) < 0) {
        error_code = errno;
        return false;
    }
    output = value.data;
    return true;
}

bool ethtool_unsupported(int error_code) {
    return error_code == EOPNOTSUPP || error_code == ENOTSUP;
}

std::vector<const char*> offload_feature_strings(OffloadFeature feature) {
    switch (feature) {
        case OffloadFeature::kGro:
            return {"rx-gro"};
        case OffloadFeature::kLro:
            return {};
        case OffloadFeature::kTso:
            // tcp-segmentation-offload 是 TSO/TSO6 及其 ECN/MangleID/ACCECN 变体的聚合；
            // 只关 tx-tcp-segmentation 会留下其它位，外部仍显示 on。整族关闭。
            return {"tx-tcp-segmentation", "tx-tcp6-segmentation",
                    "tx-tcp-ecn-segmentation", "tx-tcp-mangleid-segmentation",
                    "tx-tcp-accecn-segmentation"};
        case OffloadFeature::kGso:
            return {"tx-generic-segmentation"};
    }
    return {};
}

struct FeatureLookup {
    bool found = false;
    std::uint32_t index = 0;
    std::uint32_t blocks = 0;
    int error_code = 0;
};

FeatureLookup lookup_feature(int fd, const std::string& ifname, const char* wanted) {
    FeatureLookup result;
    if (wanted == nullptr) {
        result.error_code = EINVAL;
        return result;
    }

    ifreq request{};
    std::strncpy(request.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    std::vector<std::uint32_t> info_storage(sizeof(ethtool_sset_info) / 4 + 1);
    auto* info = reinterpret_cast<ethtool_sset_info*>(info_storage.data());
    info->cmd = ETHTOOL_GSSET_INFO;
    info->sset_mask = 1ULL << ETH_SS_FEATURES;
    request.ifr_data = reinterpret_cast<char*>(info);
    if (call_ioctl(fd, SIOCETHTOOL, &request) < 0) {
        result.error_code = errno;
        return result;
    }
    if ((info->sset_mask & (1ULL << ETH_SS_FEATURES)) == 0) {
        result.error_code = EOPNOTSUPP;
        return result;
    }
    const auto* info_data = reinterpret_cast<const std::uint32_t*>(
        reinterpret_cast<const std::uint8_t*>(info) + offsetof(ethtool_sset_info, data));
    const std::uint32_t count = info_data[0];
    if (count == 0) {
        result.error_code = EOPNOTSUPP;
        return result;
    }
    result.blocks = (count + 31) / 32;

    const std::size_t string_bytes =
        static_cast<std::size_t>(count) * static_cast<std::size_t>(ETH_GSTRING_LEN);
    std::vector<std::uint32_t> strings_storage(
        (sizeof(ethtool_gstrings) + string_bytes + sizeof(std::uint32_t) - 1) /
        sizeof(std::uint32_t));
    auto* strings = reinterpret_cast<ethtool_gstrings*>(strings_storage.data());
    strings->cmd = ETHTOOL_GSTRINGS;
    strings->string_set = ETH_SS_FEATURES;
    strings->len = count;
    request.ifr_data = reinterpret_cast<char*>(strings);
    if (call_ioctl(fd, SIOCETHTOOL, &request) < 0) {
        result.error_code = errno;
        return result;
    }
    if (strings->len != count) {
        result.error_code = EINVAL;
        return result;
    }

    const auto* names = reinterpret_cast<const char*>(strings) + offsetof(ethtool_gstrings, data);
    for (std::uint32_t index = 0; index < count; ++index) {
        const char* name = names + static_cast<std::size_t>(index) * ETH_GSTRING_LEN;
        if (std::strncmp(name, wanted, ETH_GSTRING_LEN) == 0) {
            result.found = true;
            result.index = index;
            return result;
        }
    }
    result.error_code = EOPNOTSUPP;
    return result;
}

bool read_feature_bit(int fd, const std::string& ifname, std::uint32_t index,
                      std::uint32_t blocks, bool& enabled, int& error_code) {
    std::vector<std::uint32_t> storage(
        (sizeof(ethtool_gfeatures) + sizeof(std::uint32_t) - 1) / sizeof(std::uint32_t) +
        static_cast<std::size_t>(blocks) * 4);
    auto* features = reinterpret_cast<ethtool_gfeatures*>(storage.data());
    features->cmd = ETHTOOL_GFEATURES;
    features->size = blocks;
    ifreq request{};
    std::strncpy(request.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    request.ifr_data = reinterpret_cast<char*>(features);
    if (call_ioctl(fd, SIOCETHTOOL, &request) < 0) {
        error_code = errno;
        return false;
    }
    if (features->size > blocks) {
        error_code = EINVAL;
        return false;
    }
    const auto* blocks_ptr = reinterpret_cast<const ethtool_get_features_block*>(
        reinterpret_cast<const std::uint8_t*>(features) + offsetof(ethtool_gfeatures, features));
    enabled = (blocks_ptr[index / 32].requested & (1u << (index % 32))) != 0;
    return true;
}

bool set_feature_bit(int fd, const std::string& ifname, std::uint32_t index,
                     std::uint32_t blocks, bool enabled, int& error_code) {
    std::vector<std::uint32_t> storage(
        (sizeof(ethtool_sfeatures) + sizeof(std::uint32_t) - 1) / sizeof(std::uint32_t) +
        static_cast<std::size_t>(blocks) * 4);
    auto* features = reinterpret_cast<ethtool_sfeatures*>(storage.data());
    features->cmd = ETHTOOL_SFEATURES;
    features->size = blocks;
    auto* blocks_ptr = reinterpret_cast<ethtool_set_features_block*>(
        reinterpret_cast<std::uint8_t*>(features) + offsetof(ethtool_sfeatures, features));
    blocks_ptr[index / 32].valid = 1u << (index % 32);
    blocks_ptr[index / 32].requested = enabled ? (1u << (index % 32)) : 0;
    ifreq request{};
    std::strncpy(request.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    request.ifr_data = reinterpret_cast<char*>(features);
    if (call_ioctl(fd, SIOCETHTOOL, &request) < 0) {
        error_code = errno;
        return false;
    }
    return true;
}

bool read_offload_feature(int fd, const std::string& ifname, OffloadFeature feature,
                          bool& enabled, int& error_code) {
    enabled = false;
    if (feature == OffloadFeature::kLro) {
        std::uint32_t flags = 0;
        if (!ethtool_value_ioctl(fd, ifname, ETHTOOL_GFLAGS, 0, flags, error_code)) {
            return false;
        }
        enabled = (flags & ETH_FLAG_LRO) != 0;
        return true;
    }

    bool any_found = false;
    for (const char* name : offload_feature_strings(feature)) {
        const FeatureLookup lookup = lookup_feature(fd, ifname, name);
        if (!lookup.found) {
            if (!ethtool_unsupported(lookup.error_code)) {
                error_code = lookup.error_code;
                return false;
            }
            continue;
        }
        any_found = true;
        bool bit_enabled = false;
        if (!read_feature_bit(fd, ifname, lookup.index, lookup.blocks, bit_enabled, error_code)) {
            return false;
        }
        enabled = enabled || bit_enabled;
    }
    if (!any_found) {
        error_code = EOPNOTSUPP;
        return false;
    }
    return true;
}

std::string offload_error_message(const std::string& ifname, const char* action,
                                  OffloadFeature feature, int error_code) {
    return std::string("offload ") + action + ": ifname=" + ifname + " feature=" +
           offload_feature_name(feature) + " ioctl failed: " + std::strerror(error_code) +
           " (errno=" + std::to_string(error_code) + ")";
}

void log_offload_unsupported(ILogger& logger, const std::string& ifname,
                             OffloadFeature feature, int error_code) {
    logger.log(LogLevel::kInfo,
               "offload: ifname=" + ifname + " feature=" + offload_feature_name(feature) +
                   " unsupported by kernel/driver; skip (treat as disabled): " +
                   std::strerror(error_code) + " (errno=" + std::to_string(error_code) + ")");
}

OpStatus offload_error_status(int error_code) {
    return error_code == ENODEV ? OpStatus::kNotFound : OpStatus::kInternal;
}

void store_offload_state(OffloadState& state, OffloadFeature feature, bool enabled) {
    switch (feature) {
        case OffloadFeature::kGro:
            state.gro = enabled;
            break;
        case OffloadFeature::kLro:
            state.lro = enabled;
            break;
        case OffloadFeature::kTso:
            state.tso = enabled;
            break;
        case OffloadFeature::kGso:
            state.gso = enabled;
            break;
    }
}

bool valid_offload_feature(OffloadFeature feature) {
    switch (feature) {
        case OffloadFeature::kGro:
        case OffloadFeature::kLro:
        case OffloadFeature::kTso:
        case OffloadFeature::kGso:
            return true;
    }
    return false;
}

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
        const auto nsenter_probe = run_command({"nsenter", "--version"}, 2000);
        nsenter_available_ = nsenter_probe.spawned && !nsenter_probe.timed_out &&
                             nsenter_probe.exit_code == 0;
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

    VethOpResult create_veth_pair(const std::string& local, const std::string& peer,
                                  const std::string& netns = "") override {
        if (!valid_ifname(local) || !valid_ifname(peer)) {
            return VethOpResult::failure(VethOpStatus::kIoError, "invalid interface name");
        }
        if (!ip_available_) {
            return VethOpResult::failure(VethOpStatus::kUnsupported, "ip command unavailable");
        }
        const VethOpResult preflight = preflight_netns(netns);
        if (!preflight.ok()) {
            return preflight;
        }
        std::vector<std::string> command = {"ip", "link", "add", local, "type", "veth",
                                            "peer", "name", peer};
        if (!netns.empty()) {
            command.push_back("netns");
            command.push_back(netns);
        }
        return classify_ip_result(run_command(command, kIpCommandTimeoutMs),
                                  "create veth pair");
    }

    VethOpResult set_mtu(const std::string& ifname, std::uint32_t mtu,
                         const std::string& netns = "") override {
        if (!valid_ifname(ifname) || mtu == 0) {
            return VethOpResult::failure(VethOpStatus::kIoError, "invalid interface name or MTU");
        }
        if (!ip_available_) {
            return VethOpResult::failure(VethOpStatus::kUnsupported, "ip command unavailable");
        }
        const VethOpResult preflight = preflight_netns(netns);
        if (!preflight.ok()) {
            return preflight;
        }
        if (netns_target_is_pid(netns) && !nsenter_available_) {
            return VethOpResult::failure(
                VethOpStatus::kUnsupported,
                "nsenter command not found (required to configure peer in a pid netns)");
        }
        return classify_ip_result(
            run_command(in_netns_command(netns, {"link", "set", "dev", ifname, "mtu",
                                                 std::to_string(mtu)}),
                        kIpCommandTimeoutMs),
            "set interface MTU");
    }

    VethOpResult set_up(const std::string& ifname, const std::string& netns = "") override {
        if (!valid_ifname(ifname)) {
            return VethOpResult::failure(VethOpStatus::kIoError, "invalid interface name");
        }
        if (!ip_available_) {
            return VethOpResult::failure(VethOpStatus::kUnsupported, "ip command unavailable");
        }
        const VethOpResult preflight = preflight_netns(netns);
        if (!preflight.ok()) {
            return preflight;
        }
        if (netns_target_is_pid(netns) && !nsenter_available_) {
            return VethOpResult::failure(
                VethOpStatus::kUnsupported,
                "nsenter command not found (required to configure peer in a pid netns)");
        }
        return classify_ip_result(
            run_command(in_netns_command(netns, {"link", "set", "dev", ifname, "up"}),
                        kIpCommandTimeoutMs),
            "set interface up");
    }

    OpResult query_offload(const std::string& ifname, OffloadState& out) override {
        if (!valid_ifname(ifname) || ifname == "any" || ifname.size() >= IFNAMSIZ) {
            return OpResult::failure(OpStatus::kInvalidArgument,
                                     "offload query: ifname must name a concrete interface");
        }
        ScopedFd socket_fd(::socket(AF_INET, SOCK_DGRAM, 0));
        if (socket_fd.get() < 0) {
            return OpResult::failure(
                OpStatus::kInternal,
                std::string("offload query: socket(AF_INET/SOCK_DGRAM) failed: ") +
                    std::strerror(errno));
        }
        OffloadState state;
        const std::array<OffloadFeature, 4> features = {
            OffloadFeature::kGro, OffloadFeature::kLro, OffloadFeature::kTso,
            OffloadFeature::kGso};
        for (const auto feature : features) {
            bool enabled = false;
            int error_code = 0;
            if (!read_offload_feature(socket_fd.get(), ifname, feature, enabled, error_code)) {
                if (!ethtool_unsupported(error_code)) {
                    return OpResult::failure(
                        offload_error_status(error_code),
                        offload_error_message(ifname, "query", feature, error_code));
                }
                log_offload_unsupported(logger_, ifname, feature, error_code);
                enabled = false;
            }
            store_offload_state(state, feature, enabled);
        }
        out = state;
        return OpResult::success();
    }

    OpResult disable_offload(const std::string& ifname, OffloadFeature feature) override {
        if (!valid_ifname(ifname) || ifname == "any" || ifname.size() >= IFNAMSIZ) {
            return OpResult::failure(OpStatus::kInvalidArgument,
                                     "offload disable: ifname must name a concrete interface");
        }
        if (!valid_offload_feature(feature)) {
            return OpResult::failure(OpStatus::kInvalidArgument,
                                     "offload disable: unknown offload feature");
        }
        ScopedFd socket_fd(::socket(AF_INET, SOCK_DGRAM, 0));
        if (socket_fd.get() < 0) {
            return OpResult::failure(
                OpStatus::kInternal,
                std::string("offload disable: socket(AF_INET/SOCK_DGRAM) failed: ") +
                    std::strerror(errno));
        }

        bool enabled = false;
        int error_code = 0;
        if (!read_offload_feature(socket_fd.get(), ifname, feature, enabled, error_code)) {
            if (ethtool_unsupported(error_code)) {
                log_offload_unsupported(logger_, ifname, feature, error_code);
                return OpResult::success();
            }
            return OpResult::failure(offload_error_status(error_code),
                                     offload_error_message(ifname, "disable", feature,
                                                           error_code));
        }
        if (!enabled) {
            return OpResult::success();
        }

        if (feature == OffloadFeature::kLro) {
            std::uint32_t flags = 0;
            if (!ethtool_value_ioctl(socket_fd.get(), ifname, ETHTOOL_GFLAGS, 0, flags,
                                     error_code)) {
                if (ethtool_unsupported(error_code)) {
                    log_offload_unsupported(logger_, ifname, feature, error_code);
                    return OpResult::success();
                }
                return OpResult::failure(
                    offload_error_status(error_code),
                    offload_error_message(ifname, "disable", feature, error_code));
            }
            flags &= ~static_cast<std::uint32_t>(ETH_FLAG_LRO);
            std::uint32_t ignored = 0;
            if (!ethtool_value_ioctl(socket_fd.get(), ifname, ETHTOOL_SFLAGS, flags, ignored,
                                     error_code)) {
                if (ethtool_unsupported(error_code)) {
                    log_offload_unsupported(logger_, ifname, feature, error_code);
                    return OpResult::success();
                }
                return OpResult::failure(
                    offload_error_status(error_code),
                    offload_error_message(ifname, "disable", feature, error_code));
            }
        } else {
            bool any_found = false;
            for (const char* name : offload_feature_strings(feature)) {
                const FeatureLookup lookup = lookup_feature(socket_fd.get(), ifname, name);
                if (!lookup.found) {
                    if (!ethtool_unsupported(lookup.error_code)) {
                        return OpResult::failure(
                            offload_error_status(lookup.error_code),
                            offload_error_message(ifname, "disable", feature,
                                                  lookup.error_code));
                    }
                    continue;
                }
                any_found = true;
                bool bit_enabled = false;
                if (!read_feature_bit(socket_fd.get(), ifname, lookup.index, lookup.blocks,
                                      bit_enabled, error_code)) {
                    return OpResult::failure(
                        offload_error_status(error_code),
                        offload_error_message(ifname, "disable", feature, error_code));
                }
                if (!bit_enabled) {
                    continue;
                }
                if (!set_feature_bit(socket_fd.get(), ifname, lookup.index, lookup.blocks, false,
                                     error_code)) {
                    if (ethtool_unsupported(error_code)) {
                        log_offload_unsupported(logger_, ifname, feature, error_code);
                        return OpResult::success();
                    }
                    return OpResult::failure(
                        offload_error_status(error_code),
                        offload_error_message(ifname, "disable", feature, error_code));
                }
            }
            if (!any_found) {
                log_offload_unsupported(logger_, ifname, feature, EOPNOTSUPP);
                return OpResult::success();
            }
        }

        if (!read_offload_feature(socket_fd.get(), ifname, feature, enabled, error_code)) {
            if (ethtool_unsupported(error_code)) {
                log_offload_unsupported(logger_, ifname, feature, error_code);
                return OpResult::success();
            }
            return OpResult::failure(offload_error_status(error_code),
                                     offload_error_message(ifname, "re-read", feature,
                                                           error_code));
        }
        if (enabled) {
            return OpResult::failure(
                OpStatus::kInternal,
                std::string("offload disable: ifname=") + ifname + " feature=" +
                    offload_feature_name(feature) + " is still enabled after set");
        }
        return OpResult::success();
    }

private:
    std::filesystem::path root_;
    ILogger& logger_;
    bool ip_available_ = false;
    bool nsenter_available_ = false;
};

}  // namespace

void set_ioctl_hook_for_tests(IoctlFn fn) {
    g_ioctl_hook = fn;
}

std::unique_ptr<INetworkSystem> create_network_system(const std::string& sysfs_root,
                                                      ILogger& logger, std::string& error) {
    if (sysfs_root.empty()) {
        error = "platform.sysfs_root must not be empty";
        return nullptr;
    }
    return std::make_unique<NetworkSystem>(sysfs_root, logger);
}

}  // namespace probe
