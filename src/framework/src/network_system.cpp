#include "probe/network.hpp"

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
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
#include <utility>

namespace probe {
namespace {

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

OpResult errno_failure(const char* operation, int error) {
    return OpResult::failure(OpStatus::kStorageError,
                             std::string(operation) + ": " + std::strerror(error));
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
            return errno_failure("bind packet socket", errno);
        }
        bound_ = true;

        if (promiscuous && ifindex != 0) {
            packet_mreq request{};
            request.mr_ifindex = static_cast<int>(ifindex);
            request.mr_type = PACKET_MR_PROMISC;
            if (::setsockopt(fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &request, sizeof(request)) <
                0) {
                return errno_failure("enable promiscuous mode", errno);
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

    OpResult send(const std::uint8_t* data, std::size_t length) override {
        if (fd_ < 0 || !bound_) {
            return OpResult::failure(OpStatus::kInternal, "packet socket is not bound");
        }
        const ssize_t sent = ::sendto(fd_, data, length, MSG_DONTWAIT,
                                      reinterpret_cast<const sockaddr*>(&address_),
                                      sizeof(address_));
        if (sent < 0) {
            const int error = errno;
            if (error == EAGAIN || error == EWOULDBLOCK || error == ENOBUFS) {
                return OpResult::failure(
                    OpStatus::kConflict,
                    std::string("packet send would block: ") + std::strerror(error));
            }
            return errno_failure("send packet", error);
        }
        if (static_cast<std::size_t>(sent) != length) {
            return OpResult::failure(OpStatus::kInternal, "packet send truncated");
        }
        return OpResult::success();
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
    explicit NetworkSystem(std::string sysfs_root) : root_(std::move(sysfs_root)) {}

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
        link.operstate_up = read_text_file(directory / "operstate") == "up";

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

    std::unique_ptr<IPacketSocket> open_packet_socket(std::string& error) override {
        const int fd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        if (fd < 0) {
            error = std::string("socket(AF_PACKET): ") + std::strerror(errno);
            return nullptr;
        }
        return std::make_unique<PacketSocket>(fd);
    }

private:
    std::filesystem::path root_;
};

}  // namespace

std::unique_ptr<INetworkSystem> create_network_system(const std::string& sysfs_root, ILogger&,
                                                      std::string& error) {
    if (sysfs_root.empty()) {
        error = "platform.sysfs_root must not be empty";
        return nullptr;
    }
    return std::make_unique<NetworkSystem>(sysfs_root);
}

}  // namespace probe
