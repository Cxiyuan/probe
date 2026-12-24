#pragma once

// 收包模块契约（contract-v1.4.0）。

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "probe/network.hpp"
#include "probe/types.hpp"

namespace probe {

struct CaptureConfig {
    // "any" 表示所有接口；否则为具体网卡名，如 "eth0"。默认抓所有接口。
    std::string interface_name = "any";
    // 这些接口上的帧一律不交付，用于避免把注入 veth 的帧再次捕获形成回环。
    // 由框架根据 dispatch 的引擎端点自动填充；接口名必须在 open 时解析。
    std::vector<std::string> exclude_interfaces;
    // 单帧缓冲上限。open 时校验：具体接口要求 snaplen >= 该接口 MTU；"any" 要求 >= 候选接口
    // （排除 lo 与本项目的引擎 veth）MTU 最大值；取不到候选或不足则 open 失败。
    // 仍发生内核截断的帧由 capture 丢弃（记日志），不交付、不转发。
    std::uint32_t snaplen = 65536;
    bool promiscuous = true;
};

// 仅在本回调返回前有效；不得在回调内保存 FrameView 或其 data 指针。
// data 不保证内存对齐，读取多字节字段必须使用 probe/wire.hpp 的辅助函数。
using FrameSink = std::function<void(FrameView frame)>;

class ICapture {
public:
    virtual ~ICapture() = default;

    // 打开 AF_PACKET socket（必须经 INetworkSystem::open_packet_socket，不得直接系统调用）。
    // 具体接口在 bind 之前读取管理态：admin_up=false 时调用 INetworkSystem::set_up 置 up；
    // 已 up 不写设备；interface_name=="any" 跳过该步。set_up 失败则 open 失败，错误文本
    // 带接口名与结构化原因。其余失败（无权限、接口不存在等）同样返回错误。
    virtual OpResult open() = 0;

    // 阻塞收包，直到 stop() 被调用。每收到一帧同步调用 sink。
    // sink 不得抛出；实现必须容忍 EINTR。
    // exclude_interfaces 在 open 时解析，并至少每 1 秒重新解析一次（veth 可能后创建）。
    virtual void run(const FrameSink& sink) = 0;

    // 线程安全、幂等。返回后 run() 应尽快结束（建议 poll 超时 <= 500ms）。
    virtual void stop() = 0;

    // 在 run() 返回后调用，幂等。
    virtual void close() = 0;
};

std::unique_ptr<ICapture> create_capture(const CaptureConfig& config, INetworkSystem& network,
                                         ILogger& logger, std::string& error);

}  // namespace probe
