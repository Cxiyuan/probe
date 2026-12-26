#pragma once

// 共享文本脱敏（FEAT-06b）。probe 自己生成/回显的字符串（审计、健康 detail、
// 业务 last_error 等）在进入 JSON 或日志前统一经过该函数：
//  - 控制字符（< 0x20 与 DEL）压成单个空格；
//  - 非法 UTF-8（ill-formed / overlong / surrogate / > U+10FFFF / 截断）变 '?'；
//  - 按字节限长，且只在完整 UTF-8 码点边界截断（避免 nlohmann::json::dump
//    因半截码点抛 type_error.316）。
// UTF-8 校验按 Unicode 表 3-7。

#include <cstddef>
#include <string>

namespace probe {

std::string sanitize_utf8(const std::string& text, std::size_t max_bytes);

}  // namespace probe
