#pragma once

// filter 模块内部工具：规则字段的规范化与解析。
// 契约见 docs/interfaces/01-rule-model.md 第 1 节（规范形式与规范化算法）。
// 本文件不是契约头文件，仅供 src/modules/filter/ 内部使用。

#include <cstddef>
#include <cstdint>
#include <string>

#include "probe/rule.hpp"
#include "probe/types.hpp"

namespace probe {
namespace filter_internal {

// 单个字段允许的最大长度（字符数）。
inline constexpr std::size_t kMaxFieldLength = 128;

// 合法空白只有空格、\t、\r、\n（01-rule-model 1.3 第 1 步）。
bool is_ascii_space(char ch) noexcept;

// 去掉首尾空白。若剩余内容里仍含空白则返回 false（其余位置出现空白即非法）。
bool trim_field(const std::string& text, std::string& out);

// 把 IP 字段规范化为 "any" 或 "a.b.c.d/len"（len 1..32，host 位已清零）。
bool parse_cidr(const std::string& text, std::string& canonical, std::string& error);

// 把规范形式转换回网络地址与掩码（网络字节序整数表示，与帧解析口径一致）。
// 只接受 parse_cidr 的输出格式；非法返回 false。
bool cidr_to_netmask(const std::string& canonical, std::uint32_t& net, std::uint32_t& mask);

// 端口：0 表示 any；否则 1..65535。
bool parse_port(const std::string& text, std::uint16_t& port, std::string& error);

// 协议：0 表示 any，6 = TCP，17 = UDP。
bool parse_proto(const std::string& text, std::uint8_t& proto, std::string& error);

// "any" 或 "a.b.c.d/len" 的规范输出。
std::string format_cidr(std::uint32_t net, std::uint32_t mask);

}  // namespace filter_internal
}  // namespace probe
