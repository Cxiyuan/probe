#include "probe/connector/envelope.hpp"

#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <utility>

#include "probe/connector/time_util.hpp"

namespace probe {
namespace connector {
namespace {

bool parse_object(std::string_view text, nlohmann::json& out, std::string& error) {
    if (text.empty()) {
        error = "empty JSON record";
        return false;
    }
    out = nlohmann::json::parse(text.begin(), text.end(), nullptr, false);
    if (out.is_discarded()) {
        error = "invalid JSON record";
        return false;
    }
    if (!out.is_object()) {
        error = "JSON record must be an object";
        return false;
    }
    if (out.empty()) {
        // payload=null 时 raw 必须是非空对象（FEAT-05 schema minProperties=1）。
        error = "JSON record must not be empty";
        return false;
    }
    return true;
}

bool json_number(const nlohmann::json& value, double& out) {
    if (value.is_number_float()) {
        out = value.get<double>();
        return std::isfinite(out);
    }
    if (value.is_number_integer()) {
        out = static_cast<double>(value.get<std::int64_t>());
        return std::isfinite(out);
    }
    if (value.is_number_unsigned()) {
        out = static_cast<double>(value.get<std::uint64_t>());
        return std::isfinite(out);
    }
    return false;
}

bool string_number(const std::string& text, double& out) {
    if (text.empty()) {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    const double parsed = std::strtod(text.c_str(), &end);
    if (end == nullptr || *end != '\0' || errno == ERANGE || !std::isfinite(parsed)) {
        return false;
    }
    out = parsed;
    return true;
}

// Zeek 的缺失值是 "-"；空串同样视为缺失。community_id 不做伪造/截断。
std::string string_field(const nlohmann::json& record, const char* key) {
    if (!record.contains(key)) {
        return {};
    }
    const auto& value = record.at(key);
    if (!value.is_string()) {
        return {};
    }
    const std::string text = value.get<std::string>();
    if (text.empty() || text == "-") {
        return {};
    }
    return text;
}

nlohmann::json string_or_null_field(const nlohmann::json& record, const char* key) {
    const std::string text = string_field(record, key);
    if (text.empty()) {
        return nullptr;
    }
    return text;
}

nlohmann::json numeric_string_field(const nlohmann::json& record, const char* key) {
    if (!record.contains(key)) {
        return nullptr;
    }
    const auto& value = record.at(key);
    if (value.is_string()) {
        const std::string text = value.get<std::string>();
        if (text.empty() || text == "-") {
            return nullptr;
        }
        return text;
    }
    if (value.is_number_integer()) {
        return std::to_string(value.get<std::int64_t>());
    }
    if (value.is_number_unsigned()) {
        return std::to_string(value.get<std::uint64_t>());
    }
    return nullptr;
}

bool zeek_observed_ms(const nlohmann::json& record, std::int64_t& out_ms) {
    if (!record.contains("ts")) {
        return false;
    }
    const auto& value = record.at("ts");
    double seconds = 0.0;
    if (json_number(value, seconds)) {
        return zeek_ts_to_epoch_ms(seconds, out_ms);
    }
    if (value.is_string() && string_number(value.get<std::string>(), seconds)) {
        return zeek_ts_to_epoch_ms(seconds, out_ms);
    }
    return false;
}

bool suricata_observed_ms(const nlohmann::json& record, std::int64_t& out_ms) {
    if (!record.contains("timestamp")) {
        return false;
    }
    const auto& value = record.at("timestamp");
    if (value.is_string()) {
        return parse_rfc3339_ms(value.get<std::string>(), out_ms);
    }
    double seconds = 0.0;
    if (json_number(value, seconds)) {
        return zeek_ts_to_epoch_ms(seconds, out_ms);
    }
    return false;
}

}  // namespace

RouteStatus route_zeek_stream(const std::string& stream, EventRoute& route) {
    if (stream == "notice") {
        return RouteStatus::kExcludedStream;
    }
    if (stream == "conn") {
        route = EventRoute{"zeek.conn", kZeekTopic};
        return RouteStatus::kOk;
    }
    if (stream == "http") {
        route = EventRoute{"zeek.http", kZeekTopic};
        return RouteStatus::kOk;
    }
    if (stream == "dns") {
        route = EventRoute{"zeek.dns", kZeekTopic};
        return RouteStatus::kOk;
    }
    if (stream == "ssl") {
        route = EventRoute{"zeek.ssl", kZeekTopic};
        return RouteStatus::kOk;
    }
    if (stream == "files") {
        route = EventRoute{"zeek.files", kZeekTopic};
        return RouteStatus::kOk;
    }
    return RouteStatus::kUnknownStream;
}

nlohmann::json cap_raw_record(const nlohmann::json& record) {
    if (!record.is_object() || record.dump().size() <= kRawMaxBytes) {
        return record;
    }
    // 给 validator（Python json.dumps）与 nlohmann 的序列化差异留出余量。
    constexpr std::size_t kBudget = kRawMaxBytes - 512;
    const std::size_t original_bytes = record.dump().size();
    nlohmann::json truncated = nlohmann::json::object();
    truncated[kRawTruncatedMarker] = true;
    truncated[kRawOriginalBytesKey] = original_bytes;
    truncated[kRawTruncatedReasonKey] = "raw exceeds 64KiB contract limit";
    for (auto it = record.begin(); it != record.end(); ++it) {
        nlohmann::json candidate = truncated;
        candidate[it.key()] = it.value();
        if (candidate.dump().size() > kBudget) {
            // 某个字段放不下就停止：保留的是按键序可容纳的前缀，结果仍是合法 object。
            break;
        }
        truncated = std::move(candidate);
    }
    return truncated;
}

bool RawFallbackMapper::map_zeek(const std::string&, const nlohmann::json&, nlohmann::json&,
                                 std::string& reason) {
    reason = "payload mapper unavailable (FEAT-05); raw fallback";
    return false;
}

bool RawFallbackMapper::map_suricata_alert(const nlohmann::json&, nlohmann::json&,
                                           std::string& reason) {
    reason = "payload mapper unavailable (FEAT-05); raw fallback";
    return false;
}

EnvelopeBuilder::EnvelopeBuilder(EnvelopeContext context) : context_(std::move(context)) {
    if (context_.id_generator == nullptr) {
        context_.id_generator = &fallback_generator_;
    }
    if (context_.mapper == nullptr) {
        context_.mapper = &fallback_mapper_;
    }
}

std::int64_t EnvelopeBuilder::fallback_now_ms() const {
    return context_.now_ms != nullptr ? context_.now_ms() : system_now_ms();
}

std::string EnvelopeBuilder::next_event_id() {
    return context_.id_generator->next();
}

nlohmann::json EnvelopeBuilder::build_envelope(const std::string& source,
                                               const std::string& event_type,
                                               const nlohmann::json& record,
                                               const nlohmann::json* payload,
                                               const std::string& event_id,
                                               std::int64_t observed_ms,
                                               const std::string& community_id,
                                               const nlohmann::json& zeek_uid,
                                               const nlohmann::json& flow_id) const {
    nlohmann::json envelope;
    envelope["probe_id"] = context_.probe_id;
    envelope["source"] = source;
    envelope["event_type"] = event_type;
    envelope["event_version"] = kEventVersion;
    envelope["event_id"] = event_id;
    envelope["observed_at"] = format_rfc3339_ms(observed_ms);
    envelope["community_id"] = community_id.empty() ? nlohmann::json(nullptr)
                                                    : nlohmann::json(community_id);
    envelope["zeek_uid"] = zeek_uid;
    envelope["flow_id"] = flow_id;
    if (payload == nullptr) {
        envelope["payload"] = nullptr;
        envelope["raw"] = cap_raw_record(record);
    } else {
        envelope["payload"] = *payload;
        envelope["raw"] = nullptr;
    }
    return envelope;
}

EnvelopeStatus EnvelopeBuilder::build_zeek(const std::string& stream,
                                           std::string_view payload_json, BuiltEvent& out,
                                           std::string& error) {
    EventRoute route;
    const RouteStatus route_status = route_zeek_stream(stream, route);
    if (route_status == RouteStatus::kExcludedStream) {
        error = "stream notice.log is excluded from probe.zeek.v1";
        return EnvelopeStatus::kExcludedStream;
    }
    if (route_status == RouteStatus::kUnknownStream) {
        error = "stream \"" + stream + "\" is not registered in SPK-03";
        return EnvelopeStatus::kUnknownStream;
    }

    nlohmann::json record;
    if (!parse_object(payload_json, record, error)) {
        return EnvelopeStatus::kInvalidRecord;
    }

    std::int64_t observed_ms = 0;
    bool fallback = false;
    if (!zeek_observed_ms(record, observed_ms)) {
        observed_ms = fallback_now_ms();
        fallback = true;
    }

    const std::string community_id = string_field(record, "community_id");
    const nlohmann::json zeek_uid = string_or_null_field(record, "uid");
    const nlohmann::json flow_id = numeric_string_field(record, "flow_id");

    nlohmann::json mapped_payload;
    std::string map_reason;
    nlohmann::json* payload = nullptr;
    if (context_.mapper != nullptr &&
        context_.mapper->map_zeek(stream, record, mapped_payload, map_reason) &&
        !mapped_payload.is_null()) {
        payload = &mapped_payload;
    }

    const std::string event_id = next_event_id();
    const nlohmann::json envelope = build_envelope("zeek", route.event_type, record, payload,
                                                   event_id, observed_ms, community_id,
                                                   zeek_uid, flow_id);
    out = BuiltEvent{};
    out.topic = route.topic;
    out.key = make_partition_key(context_.probe_id, community_id, event_id);
    out.value = envelope.dump();
    out.event_id = event_id;
    out.event_type = route.event_type;
    out.timestamp_fallback = fallback;
    return EnvelopeStatus::kOk;
}

EnvelopeStatus EnvelopeBuilder::build_suricata_alert(std::string_view line, BuiltEvent& out,
                                                     std::string& error) {
    nlohmann::json record;
    if (!parse_object(line, record, error)) {
        return EnvelopeStatus::kInvalidRecord;
    }
    if (!record.contains("event_type") || !record.at("event_type").is_string()) {
        error = "EVE record has no event_type";
        return EnvelopeStatus::kInvalidRecord;
    }
    if (record.at("event_type").get<std::string>() != "alert") {
        return EnvelopeStatus::kNotAlert;
    }

    std::int64_t observed_ms = 0;
    bool fallback = false;
    if (!suricata_observed_ms(record, observed_ms)) {
        observed_ms = fallback_now_ms();
        fallback = true;
    }

    const std::string community_id = string_field(record, "community_id");
    const nlohmann::json flow_id = numeric_string_field(record, "flow_id");

    nlohmann::json mapped_payload;
    std::string map_reason;
    nlohmann::json* payload = nullptr;
    if (context_.mapper != nullptr &&
        context_.mapper->map_suricata_alert(record, mapped_payload, map_reason) &&
        !mapped_payload.is_null()) {
        payload = &mapped_payload;
    }

    const std::string event_id = next_event_id();
    const nlohmann::json envelope =
        build_envelope("suricata", "suricata.alert", record, payload, event_id, observed_ms,
                       community_id, nlohmann::json(nullptr), flow_id);
    out = BuiltEvent{};
    out.topic = kSuricataAlertTopic;
    out.key = make_partition_key(context_.probe_id, community_id, event_id);
    out.value = envelope.dump();
    out.event_id = event_id;
    out.event_type = "suricata.alert";
    out.timestamp_fallback = fallback;
    return EnvelopeStatus::kOk;
}

std::string make_partition_key(const std::string& probe_id, const std::string& community_id,
                               const std::string& event_id) {
    if (!community_id.empty()) {
        return community_id;
    }
    if (!probe_id.empty() && !event_id.empty()) {
        return probe_id + ":" + event_id;
    }
    return {};
}

}  // namespace connector
}  // namespace probe
