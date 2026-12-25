#pragma once

// 文本脱敏/限长：日志、health.last_error、错误帧 message 共用，
// 保证控制面不放大 payload，也不把换行/控制字符带进日志或协议帧。

#include <cstddef>
#include <string>
#include <string_view>

namespace probe {
namespace connector {

// 将控制字符替换为空格，并截断到 max_len 字节（不切断 UTF-8 的简单截断即可：
// 只在 ASCII 控制字符层面处理，跨字节截断最多产生一个替换字符，不影响协议安全）。
std::string sanitize_text(std::string_view input, std::size_t max_len);

// probe_id / stream 等标识符：1..max_len，ASCII 字母/数字/'.'/'_'/'-'。
bool valid_identifier(std::string_view text, std::size_t max_len) noexcept;

}  // namespace connector
}  // namespace probe
