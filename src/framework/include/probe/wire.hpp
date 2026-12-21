#pragma once

// 未对齐安全的帧字段读取辅助（仅 targets linux/amd64，小端假定）。
//
// AF_PACKET 交付的帧起始地址不保证 2/4 字节对齐，直接 reinterpret_cast 成 uint16_t/uint32_t
// 读取属于未定义行为。所有从帧中读取多字节整数的代码必须使用本文件的函数（内部 std::memcpy）。
//
// 架构约束（owner 裁定）：目标仅 linux/amd64；本文件不做端序/架构检测，也不提供大端路径。

#include <cstdint>
#include <cstring>

namespace probe {
namespace wire {

inline std::uint8_t u8(const std::uint8_t* data) noexcept {
    return *data;
}

// 读取网络字节序（大端）16 位整数；host 假定小端。
inline std::uint16_t be16(const std::uint8_t* data) noexcept {
    std::uint16_t raw = 0;
    std::memcpy(&raw, data, sizeof(raw));
    return static_cast<std::uint16_t>((raw >> 8) | (raw << 8));
}

// 读取网络字节序（大端）32 位整数；host 假定小端。
inline std::uint32_t be32(const std::uint8_t* data) noexcept {
    std::uint32_t raw = 0;
    std::memcpy(&raw, data, sizeof(raw));
    return ((raw & 0x000000FFu) << 24) | ((raw & 0x0000FF00u) << 8) |
           ((raw & 0x00FF0000u) >> 8) | ((raw & 0xFF000000u) >> 24);
}

}  // namespace wire
}  // namespace probe
