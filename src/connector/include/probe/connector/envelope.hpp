#pragma once

// SPK-03 envelope / topic / partition key 的 connector 侧实现。
//
// v1 只冻结稳定核心：本文件负责 topic 选择、envelope 必填键、observed_at、
// event_id、community_id/zeek_uid/flow_id 与分区键。OCSF payload 映射由 FEAT-05
// 提供的映射器实现；在映射器就绪前使用 raw fallback（payload=null、raw=原始记录），
// 这是 SPK-03 §3.1 允许的合法形状，不得把未映射记录静默丢弃。
//
// 时间规则（FEAT-05 CONTRACT §5.4 / MAPPING）：observed_at 只能来自来源记录；
// 缺 ts（Zeek）/缺或非法 timestamp（Suricata EVE）时无法生成 observed_at，
// 返回 kInvalidTimestamp，由 ingest 审计并丢弃，不得用接收时刻伪造。
//
// 分区键优先级（SPK-03 §3）：
//   1. community_id（非空）
//   2. probe_id + ":" + event_id（probe_id 由配置保证非空）
//   3. 空键（轮询分区）——仅当 1/2 都不可用时；正常配置下不会出现。
//
// topic 固定，不可配置：
//   zeek.conn/http/dns/ssl/files -> probe.zeek.v1
//   suricata.alert              -> probe.suricata.alert.v1
// 未在契约登记的 stream 不动态拼接 event_type：丢弃并审计（notice.log 明确排除）。

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "probe/connector/ulid.hpp"

namespace probe {
namespace connector {

inline constexpr const char* kZeekTopic = "probe.zeek.v1";
inline constexpr const char* kSuricataAlertTopic = "probe.suricata.alert.v1";
inline constexpr const char* kEventVersion = "1.0.0";

// FEAT-05 CONTRACT §6.2：raw 序列化上限 64 KiB，由 producer（connector）截断并标记；
// mapper 不截断。超限时保留可容纳的字段，并写入 _probe_truncated/_probe_raw_bytes/
// _probe_truncated_reason 供审计（validator 对 _probe_truncated 报 warning）。
inline constexpr std::size_t kRawMaxBytes = 64 * 1024;
inline constexpr const char* kRawTruncatedMarker = "_probe_truncated";
inline constexpr const char* kRawOriginalBytesKey = "_probe_raw_bytes";
inline constexpr const char* kRawTruncatedReasonKey = "_probe_truncated_reason";

enum class RouteStatus : std::uint8_t {
    kOk = 0,
    kExcludedStream,
    kUnknownStream,
};

struct EventRoute {
    std::string event_type;
    std::string topic;
};

// 只登记 SPK-03 §2.1/§3 已冻结的 event_type。
RouteStatus route_zeek_stream(const std::string& stream, EventRoute& route);

// 应用 CONTRACT §6.2 的 raw 序列化上限：未超限时原样返回；超限时返回一个
// 仍为 object 的截断结果（保留可容纳字段 + 审计标记），保证 ≤ kRawMaxBytes。
nlohmann::json cap_raw_record(const nlohmann::json& record);

// OCSF 映射接口：返回 false 表示走 raw fallback（payload=null，raw=记录）。
// 实现必须线程安全（多个 UDS reader 线程并发调用）。默认实现始终返回 false。
class IEventMapper {
public:
    virtual ~IEventMapper() = default;

    virtual bool map_zeek(const std::string& stream, const nlohmann::json& record,
                          nlohmann::json& payload, std::string& reason) = 0;
    virtual bool map_suricata_alert(const nlohmann::json& record, nlohmann::json& payload,
                                    std::string& reason) = 0;
};

class RawFallbackMapper final : public IEventMapper {
public:
    bool map_zeek(const std::string& stream, const nlohmann::json& record,
                  nlohmann::json& payload, std::string& reason) override;
    bool map_suricata_alert(const nlohmann::json& record, nlohmann::json& payload,
                            std::string& reason) override;
};

enum class EnvelopeStatus : std::uint8_t {
    kOk = 0,
    kUnknownStream,
    kExcludedStream,
    kInvalidRecord,
    kInvalidTimestamp,
    kNotAlert,
};

struct BuiltEvent {
    std::string topic;
    std::string key;
    std::string value;  // envelope JSON（单行）
    std::string event_id;
    std::string event_type;
};

struct EnvelopeContext {
    std::string probe_id;
    UlidGenerator* id_generator = nullptr;
    IEventMapper* mapper = nullptr;
};

class EnvelopeBuilder {
public:
    explicit EnvelopeBuilder(EnvelopeContext context);

    // payload_json 必须是单个 JSON object（SPK-01 payload 语义）。
    // 缺 ts 或 ts 无法解析时返回 kInvalidTimestamp（不生成事件、不伪造时间）。
    EnvelopeStatus build_zeek(const std::string& stream, std::string_view payload_json,
                              BuiltEvent& out, std::string& error);

    // line 是 Suricata EVE 的一行 JSON；非 alert 返回 kNotAlert（不是错误）。
    // alert 缺 timestamp 或无法解析时返回 kInvalidTimestamp。
    EnvelopeStatus build_suricata_alert(std::string_view line, BuiltEvent& out,
                                        std::string& error);

    const std::string& probe_id() const noexcept { return context_.probe_id; }

private:
    nlohmann::json build_envelope(const std::string& source, const std::string& event_type,
                                  const nlohmann::json& record, const nlohmann::json* payload,
                                  const std::string& event_id, std::int64_t observed_ms,
                                  const std::string& community_id, const nlohmann::json& zeek_uid,
                                  const nlohmann::json& flow_id) const;
    std::string next_event_id();

    EnvelopeContext context_;
    UlidGenerator fallback_generator_;
    RawFallbackMapper fallback_mapper_;
};

// 分区键（供测试直接校验；正常路径由 build_* 调用）。
std::string make_partition_key(const std::string& probe_id, const std::string& community_id,
                               const std::string& event_id);

}  // namespace connector
}  // namespace probe
