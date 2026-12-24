#pragma once

// 平台适配契约（contract-v1.4.0）。
//
// 目的：capture / dispatch 不直接触碰 sysfs、AF_PACKET 或 ip 命令，而是依赖本接口。
// 模块单测注入替身即可在无 veth、无 CAP_NET_RAW/ADMIN 的 CI 中运行；生产实现由框架提供
// （src/framework/src/network_system.cpp），模块不得自带第二套系统访问实现。
//
// 架构约束：仅 linux/amd64；sysfs 读取、socket 创建与 veth 建链均按主机内核语义实现。

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "probe/types.hpp"

namespace probe {

struct InterfaceLink {
    bool exists = false;
    bool admin_up = false;       // IFF_UP
    bool carrier = false;        // carrier == 1
    bool peer_resolved = false;  // iflink 能在当前 netns 解析出 peer 名字
    std::string peer_name;       // peer_resolved == true 时有效
    std::uint32_t mtu = 0;       // sysfs mtu；未知为 0

    // 注意：operstate 不参与任何状态判定（需求基线 §9.2）。本接口不暴露该字段，
    // 防止模块误用 unknown/dormant 等值。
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

// 抓包接口启动时需要关闭的四项 offload。LRO 走 ethtool private flags，
// GRO/TSO/GSO 走 ethtool features；差异由 INetworkSystem 实现内部消化。
enum class OffloadFeature : std::uint8_t {
    kGro = 0,
    kLro,
    kTso,
    kGso,
};

inline const char* offload_feature_name(OffloadFeature feature) noexcept {
    switch (feature) {
        case OffloadFeature::kGro:
            return "gro";
        case OffloadFeature::kLro:
            return "lro";
        case OffloadFeature::kTso:
            return "tso";
        case OffloadFeature::kGso:
            return "gso";
    }
    return "unknown";
}

struct OffloadState {
    bool gro = false;  // true = 开启
    bool lro = false;
    bool tso = false;
    bool gso = false;
};

enum class SendStatus : std::uint8_t {
    kOk = 0,
    kWouldBlock,      // EAGAIN/EWOULDBLOCK/ENOBUFS：该路本帧丢弃，不降级
    kPayloadTooLarge, // EMSGSIZE：MTU 不匹配，单列计数，达到阈值进入 kMtuMismatch
    kLinkError,       // 其它发送错误：可能触发 kSendFailing
};

struct SendOutcome {
    SendStatus status = SendStatus::kOk;
    int error_code = 0;  // status != kOk 时的 errno，用于日志
};

enum class VethOpStatus : std::uint8_t {
    kOk = 0,
    kPermissionDenied, // 无 CAP_NET_ADMIN / EPERM
    kNameConflict,     // 接口名已被占用
    kUnsupported,      // ip/nsenter 命令缺失或内核不支持 veth
    kNetnsUnavailable, // 目标 netns 不存在、PID 未运行或无法进入
    kIoError,          // 超时或其它失败
};

struct VethOpResult {
    VethOpStatus status = VethOpStatus::kOk;
    std::string message;

    static VethOpResult success() { return {}; }

    static VethOpResult failure(VethOpStatus status, std::string message) {
        VethOpResult result;
        result.status = status;
        result.message = std::move(message);
        return result;
    }

    bool ok() const noexcept { return status == VethOpStatus::kOk; }
};

inline const char* veth_op_status_name(VethOpStatus status) noexcept {
    switch (status) {
        case VethOpStatus::kOk:
            return "ok";
        case VethOpStatus::kPermissionDenied:
            return "permission_denied";
        case VethOpStatus::kNameConflict:
            return "name_conflict";
        case VethOpStatus::kUnsupported:
            return "unsupported";
        case VethOpStatus::kNetnsUnavailable:
            return "netns_unavailable";
        case VethOpStatus::kIoError:
            return "io_error";
    }
    return "unknown";
}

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

    // 原样发送二层帧，非阻塞；返回结构化结果，禁止用 message 字符串判断错误类型。
    virtual SendOutcome send(const std::uint8_t* data, std::size_t length) = 0;

    virtual void close() = 0;  // 幂等
};

class INetworkSystem {
public:
    virtual ~INetworkSystem() = default;

    // 接口名 -> ifindex；不存在返回 0。线程安全，不抛异常。
    virtual std::uint32_t interface_index(const std::string& ifname) = 0;

    // 读取链路事实（生产实现读取 <sysfs_root>/class/net/<ifname>/）。
    // 文件缺失/权限错误时返回 exists=false 或对应字段 false，不抛异常。线程安全。
    // 不含 operstate：状态判定只使用 exists/admin_up/carrier/peer 事实。
    virtual InterfaceLink query_link(const std::string& ifname) = 0;

    // 接口 MTU；不存在/读取失败返回 0。线程安全。
    virtual std::uint32_t interface_mtu(const std::string& ifname) = 0;

    // 当前 netns 的接口名列表（无序）。生产实现读取 <sysfs_root>/class/net。
    virtual std::vector<std::string> list_interfaces() = 0;

    // 打开未绑定的 AF_PACKET SOCK_RAW 描述符。失败返回 nullptr 并写 error。
    virtual std::unique_ptr<IPacketSocket> open_packet_socket(std::string& error) = 0;

    // 以下三个为 veth 建链/配置原语（生产实现调用 ip/nsenter，带超时与退出码分类）：
    //   netns 为空：ip link add <local> type veth peer name <peer>
    //   netns 非空：ip link add <local> type veth peer name <peer> netns <netns>
    //   set_mtu/set_up 的 netns 为空：ip link set dev <ifname> ...
    //   netns 为数字 PID：nsenter -t <pid> -n -- ip link set dev <ifname> ...
    //   netns 为名称：ip -n <name> link set dev <ifname> ...
    // v1.4.0 裁定（取代 item 58）：配置了 netns 时，dispatch 在建链后同时配置对端
    // （MTU/up），两端 MTU 相同；未配置 netns 时仍只配置本端，对端由引擎侧管理。
    // 均为幂等失败安全的单步动作；是否存在/复用/冲突判断由 dispatch 负责。
    virtual VethOpResult create_veth_pair(const std::string& local, const std::string& peer,
                                          const std::string& netns = "") = 0;
    virtual VethOpResult set_mtu(const std::string& ifname, std::uint32_t mtu,
                                 const std::string& netns = "") = 0;
    virtual VethOpResult set_up(const std::string& ifname, const std::string& netns = "") = 0;

    // 查询具体接口的四项 offload。成功时填写 out；失败时 out 内容不变。
    // 失败 message 必须包含 ifname、可定位时的 feature 名以及系统返回（errno 文本）。
    // GRO/TSO/GSO 从 ETHTOOL_GFEATURES 的 features 位读取；LRO 从 private flags 读取。
    // 内核/驱动不支持某项（EOPNOTSUPP/ENOTSUP）时该项按 false（视为已关闭）返回，
    // 实现必须写一条 info 说明不支持、跳过；权限/设备不存在等错误必须返回失败。
    // 接口名 "any" 不是具体接口，由 capture 自行跳过。
    // 查询与设置均线程安全、不抛异常；实现不得要求调用方区分 LRO private flag 与其它 features。
    virtual OpResult query_offload(const std::string& ifname, OffloadState&) {
        return OpResult::failure(
            OpStatus::kInternal,
            "offload query is not implemented by this backend: ifname=" + ifname);
    }

    // 关闭单项 offload；幂等：已关闭/内核不支持该项（EOPNOTSUPP/ENOTSUP）时返回 success，
    // 不支持必须写 info。GRO/TSO/GSO 走 ETHTOOL_SFEATURES 的对应 features 位
    // （rx-gro / tx-tcp-segmentation / tx-generic-segmentation）；LRO 走 ETHTOOL_SFLAGS 的
    // private flag。实现内部必须在设置后复读该项；
    // 仍为开启、设置失败或无权限（EPERM）必须返回失败并带 feature 与系统返回。
    // 本方法不负责最终四项全关判定；capture 必须在四项 disable 后再次 query_offload，
    // 确认四项全 false，否则启动失败。LRO 与 GRO/TSO/GSO 的内核差异由实现内部处理。
    virtual OpResult disable_offload(const std::string& ifname, OffloadFeature feature) {
        return OpResult::failure(
            OpStatus::kInternal,
            std::string("offload disable is not implemented by this backend: ifname=") +
                ifname + " feature=" + offload_feature_name(feature));
    }
};

// 生产实现：sysfs_root 默认 /sys；可在配置 platform.sysfs_root 或 CLI --sysfs-root 覆盖。
std::unique_ptr<INetworkSystem> create_network_system(const std::string& sysfs_root,
                                                      ILogger& logger, std::string& error);

}  // namespace probe
