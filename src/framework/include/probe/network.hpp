#pragma once

// 平台适配契约（contract-v1）。
//
// 目的：capture / dispatch 不直接触碰 sysfs 或 AF_PACKET 系统调用，而是依赖本接口。
// 模块单测注入替身即可在无 veth、无 CAP_NET_RAW 的 CI 中运行；生产实现由框架提供
// （src/framework/src/network_system.cpp），模块不得自带第二套系统访问实现。
//
// 架构约束：仅 linux/amd64；sysfs 读取与 socket 创建均按主机内核语义实现。

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "probe/types.hpp"

namespace probe {

struct InterfaceLink {
    bool exists = false;
    bool admin_up = false;       // IFF_UP
    bool carrier = false;        // carrier == 1
    bool operstate_up = false;   // operstate == "up"
    bool peer_resolved = false;  // iflink 能在当前 netns 解析出 peer 名字
    std::string peer_name;       // peer_resolved == true 时有效
};

enum class RxStatus : std::uint8_t {
    kFrame = 0,
    kTimeout,
    kError,
};

struct RxInfo {
    std::size_t length = 0;    // 实际写入 buffer 的字节数（截断时为 capacity）
    std::uint32_t ifindex = 0; // 帧来源接口
    std::int32_t pkttype = 0;  // sockaddr_ll.sll_pkttype（PACKET_OUTGOING 等）
    bool truncated = false;    // 内核报告的帧长 > buffer 容量
};

class IPacketSocket {
public:
    virtual ~IPacketSocket() = default;

    // ifindex=0 表示任意接口；ethertype 为 host byte order（0x0003 = ETH_P_ALL）。
    // promiscuous 仅对具体接口生效。
    virtual OpResult bind(std::uint32_t ifindex, std::uint16_t ethertype, bool promiscuous) = 0;

    // 阻塞至多 timeout_ms（<0 表示无限等待）。kFrame 时 out 有效；kTimeout 为超时；
    // kError 为不可恢复错误。实现不得抛异常。
    virtual RxStatus receive(std::uint8_t* buffer, std::size_t capacity, RxInfo& out,
                             int timeout_ms) = 0;

    // 原样发送二层帧，非阻塞。EAGAIN/ENOBUFS 映射为 kConflict（该路本帧丢弃）。
    virtual OpResult send(const std::uint8_t* data, std::size_t length) = 0;

    virtual void close() = 0;  // 幂等
};

class INetworkSystem {
public:
    virtual ~INetworkSystem() = default;

    // 接口名 -> ifindex；不存在返回 0。线程安全，不抛异常。
    virtual std::uint32_t interface_index(const std::string& ifname) = 0;

    // 读取链路事实（生产实现读取 <sysfs_root>/class/net/<ifname>/）。
    // 文件缺失/权限错误时返回 exists=false 或对应字段 false，不抛异常。线程安全。
    virtual InterfaceLink query_link(const std::string& ifname) = 0;

    // 打开未绑定的 AF_PACKET SOCK_RAW 描述符。失败返回 nullptr 并写 error。
    virtual std::unique_ptr<IPacketSocket> open_packet_socket(std::string& error) = 0;
};

// 生产实现：sysfs_root 默认 /sys；可在配置 platform.sysfs_root 或 CLI --sysfs-root 覆盖。
std::unique_ptr<INetworkSystem> create_network_system(const std::string& sysfs_root,
                                                      ILogger& logger, std::string& error);

}  // namespace probe
