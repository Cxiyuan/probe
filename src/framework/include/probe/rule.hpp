#pragma once

// 过滤规则模型（契约 contract-v1.4.0）。
// 规范化与匹配语义见 docs/interfaces/01-rule-model.md。

#include <cstdint>
#include <string>

namespace probe {

// API/持久化层的原始输入。四个字段均为字符串，由 filter 模块负责规范化：
//   src_ip / dst_ip : "any" 或 IPv4 CIDR（裸 IP 视为 /32）
//   dst_port        : "any" 或十进制 1..65535
//   proto           : "any" | "tcp" | "udp"（大小写不敏感）
struct RuleInput {
    std::string src_ip;
    std::string dst_ip;
    std::string dst_port;
    std::string proto;
};

// 规范化后的规则。字段组合即规范形式：
//   src_cidr / dst_cidr : "any" 或 "a.b.c.d/len"（host 位已清零）
//   dst_port            : 0 表示 any，其余 1..65535
//   proto               : 0 表示 any，6 表示 TCP，17 表示 UDP
struct Rule {
    std::int64_t id = 0;
    std::string src_cidr;
    std::string dst_cidr;
    std::uint16_t dst_port = 0;
    std::uint8_t proto = 0;
    std::string created_at;
    std::string updated_at;
};

inline constexpr std::uint16_t kAnyPort = 0;
inline constexpr std::uint8_t kAnyProto = 0;
inline constexpr std::uint8_t kTcpProto = 6;
inline constexpr std::uint8_t kUdpProto = 17;

inline const char* proto_name(std::uint8_t proto) noexcept {
    switch (proto) {
        case kAnyProto:
            return "any";
        case kTcpProto:
            return "tcp";
        case kUdpProto:
            return "udp";
        default:
            return "unknown";
    }
}

}  // namespace probe
