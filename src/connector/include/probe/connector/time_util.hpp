#pragma once

// SPK-03 时间映射：envelope.observed_at 固定 RFC3339 UTC、毫秒精度；
// payload.time 由 FEAT-05 映射器负责，connector 不重复生成。
//
// 输入：
//   - Zeek：conn.log/http.log/dns.log/ssl.log/files.log 的 ts（epoch 秒，浮点）。
//   - Suricata EVE：timestamp（RFC3339，允许小数秒与 +0000/Z 等时区写法）。
// 解析失败表示无法生成 observed_at：调用方（envelope builder）按 FEAT-05 契约
// 返回 kInvalidTimestamp，由 ingest 审计并丢弃，不得回退接收时刻。

#include <cstdint>
#include <string>
#include <string_view>

namespace probe {
namespace connector {

// 当前 wall clock（UTC epoch 毫秒）。
std::int64_t system_now_ms();

// 单调时钟毫秒，用于控制面 updated_monotonic_ms、退避与健康 uptime。
std::uint64_t monotonic_now_ms();

// epoch 秒浮点 -> epoch 毫秒。非有限值、负数或超出 RFC3339 可表示范围时返回 false。
bool zeek_ts_to_epoch_ms(double ts_seconds, std::int64_t& out_ms);

// RFC3339（UTC 或带 ±HH:MM/±HHMM 偏移）-> epoch 毫秒；取整到毫秒（截断小数）。
bool parse_rfc3339_ms(std::string_view text, std::int64_t& out_ms);

// epoch 毫秒 -> "YYYY-MM-DDTHH:MM:SS.mmmZ"。
std::string format_rfc3339_ms(std::int64_t epoch_ms);

}  // namespace connector
}  // namespace probe
