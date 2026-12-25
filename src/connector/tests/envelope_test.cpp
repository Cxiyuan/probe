// SPK-03 envelope / topic / 分区键测试（含 FEAT-05 mapper 注入点）。

#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

#include "probe/connector/envelope.hpp"
#include "probe/connector/time_util.hpp"
#include "test_support.hpp"

namespace {

using nlohmann::json;
using probe::connector::BuiltEvent;
using probe::connector::EnvelopeBuilder;
using probe::connector::EnvelopeContext;
using probe::connector::EnvelopeStatus;
using probe::connector::IEventMapper;

class TestMapper final : public IEventMapper {
public:
    bool map_zeek(const std::string&, const json&, json& payload,
                  std::string& reason) override {
        payload = json{{"class_uid", 4001}, {"mapped", true}};
        reason = "test mapper";
        return true;
    }

    bool map_suricata_alert(const json&, json& payload, std::string& reason) override {
        payload = json{{"class_uid", 4001}, {"alert_mapped", true}};
        reason = "test mapper";
        return true;
    }
};

EnvelopeBuilder make_builder(probe::connector::UlidGenerator& generator,
                             IEventMapper* mapper = nullptr) {
    generator.seed_for_test(7);
    EnvelopeContext context;
    context.probe_id = "probe-01";
    context.id_generator = &generator;
    context.mapper = mapper;
    return EnvelopeBuilder(context);
}

bool has_required_keys(const json& envelope) {
    const char* keys[] = {"probe_id", "source",        "event_type", "event_version",
                          "event_id", "observed_at",   "community_id", "zeek_uid",
                          "flow_id",  "payload",       "raw"};
    for (const char* key : keys) {
        if (!envelope.contains(key)) {
            return false;
        }
    }
    return true;
}

void test_zeek_conn_with_community_id() {
    probe::connector::UlidGenerator generator;
    EnvelopeBuilder builder = make_builder(generator);
    const json record = {{"ts", 1798202096.789},
                         {"uid", "C1"},
                         {"community_id", "1:abc"},
                         {"flow_id", 12345},
                         {"id.orig_h", "10.0.0.1"}};
    BuiltEvent event;
    std::string error;
    CT_CHECK_EQ(static_cast<int>(builder.build_zeek("conn", record.dump(), event, error)),
                static_cast<int>(EnvelopeStatus::kOk));
    CT_CHECK_EQ(event.topic, std::string(probe::connector::kZeekTopic));
    CT_CHECK_EQ(event.event_type, std::string("zeek.conn"));
    CT_CHECK_EQ(event.key, std::string("1:abc"));

    const json envelope = json::parse(event.value);
    CT_CHECK_TRUE(has_required_keys(envelope));
    CT_CHECK_EQ(envelope["probe_id"].get<std::string>(), std::string("probe-01"));
    CT_CHECK_EQ(envelope["source"].get<std::string>(), std::string("zeek"));
    CT_CHECK_EQ(envelope["event_type"].get<std::string>(), std::string("zeek.conn"));
    CT_CHECK_EQ(envelope["event_version"].get<std::string>(),
                std::string(probe::connector::kEventVersion));
    CT_CHECK_EQ(envelope["event_id"].get<std::string>(), event.event_id);
    CT_CHECK_EQ(envelope["event_id"].get<std::string>().size(), static_cast<std::size_t>(26));
    CT_CHECK_EQ(envelope["observed_at"].get<std::string>(),
                probe::connector::format_rfc3339_ms(1798202096789));
    CT_CHECK_EQ(envelope["community_id"].get<std::string>(), std::string("1:abc"));
    CT_CHECK_EQ(envelope["zeek_uid"].get<std::string>(), std::string("C1"));
    CT_CHECK_EQ(envelope["flow_id"].get<std::string>(), std::string("12345"));
    CT_CHECK_TRUE(envelope["payload"].is_null());
    CT_CHECK_EQ(envelope["raw"]["uid"].get<std::string>(), std::string("C1"));
}

void test_zeek_key_and_ts_forms() {
    probe::connector::UlidGenerator generator;
    EnvelopeBuilder builder = make_builder(generator);
    // ts 为字符串数字同样合法（Zeek 某些配置会以字符串输出）。
    const json record = {{"ts", "1798202096.789"}, {"uid", "C2"}};
    BuiltEvent event;
    std::string error;
    CT_CHECK_EQ(static_cast<int>(builder.build_zeek("http", record.dump(), event, error)),
                static_cast<int>(EnvelopeStatus::kOk));
    CT_CHECK_EQ(event.key, std::string("probe-01:") + event.event_id);
    const json envelope = json::parse(event.value);
    CT_CHECK_EQ(envelope["observed_at"].get<std::string>(),
                probe::connector::format_rfc3339_ms(1798202096789));
    CT_CHECK_TRUE(envelope["community_id"].is_null());
    CT_CHECK_TRUE(envelope["flow_id"].is_null());
}

void test_invalid_timestamp_rejected() {
    // FEAT-05 CONTRACT §5.4 / MAPPING：缺 ts 或 timestamp 时无法生成 observed_at，
    // 必须审计并丢弃，不得用接收时刻伪造。覆盖缺失、null、非数字、负数与非 RFC3339。
    probe::connector::UlidGenerator generator;
    EnvelopeBuilder builder = make_builder(generator);

    const char* zeek_records[] = {
        R"({"uid":"C3"})",
        R"({"ts":null,"uid":"C3"})",
        R"({"ts":"not-a-number","uid":"C3"})",
        R"({"ts":-1,"uid":"C3"})",
    };
    for (const char* record : zeek_records) {
        BuiltEvent event;
        std::string error;
        CT_CHECK_EQ(static_cast<int>(builder.build_zeek("dns", record, event, error)),
                    static_cast<int>(EnvelopeStatus::kInvalidTimestamp));
        CT_CHECK_FALSE(error.empty());
        CT_CHECK_TRUE(event.value.empty());  // 不产生可投递事件
    }

    const char* eve_records[] = {
        R"({"event_type":"alert"})",
        R"({"event_type":"alert","timestamp":null})",
        R"({"event_type":"alert","timestamp":"not-a-time"})",
        R"({"event_type":"alert","timestamp":"2026-12-25T12:34:56"})",
        R"({"event_type":"alert","timestamp":null,"community_id":"1:q"})",
    };
    for (const char* line : eve_records) {
        BuiltEvent event;
        std::string error;
        CT_CHECK_EQ(static_cast<int>(builder.build_suricata_alert(line, event, error)),
                    static_cast<int>(EnvelopeStatus::kInvalidTimestamp));
        CT_CHECK_FALSE(error.empty());
        CT_CHECK_TRUE(event.value.empty());
    }
}

void test_zeek_routes_and_rejections() {
    probe::connector::UlidGenerator generator;
    EnvelopeBuilder builder = make_builder(generator);
    const char* streams[] = {"conn", "http", "dns", "ssl", "files"};
    for (const char* stream : streams) {
        BuiltEvent event;
        std::string error;
        CT_CHECK_EQ(
            static_cast<int>(builder.build_zeek(stream, R"({"ts":1798202096.0})", event, error)),
            static_cast<int>(EnvelopeStatus::kOk));
        CT_CHECK_EQ(event.event_type, std::string("zeek.") + stream);
    }
    {
        BuiltEvent event;
        std::string error;
        CT_CHECK_EQ(static_cast<int>(builder.build_zeek("notice", R"({"ts":1.0})", event,
                                                        error)),
                    static_cast<int>(EnvelopeStatus::kExcludedStream));
        CT_CHECK_EQ(static_cast<int>(builder.build_zeek("weird", R"({"ts":1.0})", event,
                                                        error)),
                    static_cast<int>(EnvelopeStatus::kUnknownStream));
        CT_CHECK_EQ(static_cast<int>(builder.build_zeek("conn", "[]", event, error)),
                    static_cast<int>(EnvelopeStatus::kInvalidRecord));
        CT_CHECK_EQ(static_cast<int>(builder.build_zeek("conn", "", event, error)),
                    static_cast<int>(EnvelopeStatus::kInvalidRecord));
        // 空对象无法满足 payload=null 时 raw 非空（schema minProperties=1）。
        CT_CHECK_EQ(static_cast<int>(builder.build_zeek("conn", "{}", event, error)),
                    static_cast<int>(EnvelopeStatus::kInvalidRecord));
    }
}

void test_suricata_alert() {
    probe::connector::UlidGenerator generator;
    EnvelopeBuilder builder = make_builder(generator);
    const json record = {{"timestamp", "2026-12-25T12:34:56.789Z"},
                         {"event_type", "alert"},
                         {"community_id", "1:xyz"},
                         {"flow_id", 99},
                         {"alert", {{"signature_id", 2000001}}}};
    BuiltEvent event;
    std::string error;
    CT_CHECK_EQ(static_cast<int>(builder.build_suricata_alert(record.dump(), event, error)),
                static_cast<int>(EnvelopeStatus::kOk));
    CT_CHECK_EQ(event.topic, std::string(probe::connector::kSuricataAlertTopic));
    CT_CHECK_EQ(event.event_type, std::string("suricata.alert"));
    CT_CHECK_EQ(event.key, std::string("1:xyz"));

    const json envelope = json::parse(event.value);
    CT_CHECK_TRUE(has_required_keys(envelope));
    CT_CHECK_EQ(envelope["source"].get<std::string>(), std::string("suricata"));
    CT_CHECK_EQ(envelope["observed_at"].get<std::string>(),
                probe::connector::format_rfc3339_ms(1798202096789));
    CT_CHECK_TRUE(envelope["zeek_uid"].is_null());
    CT_CHECK_EQ(envelope["flow_id"].get<std::string>(), std::string("99"));
    CT_CHECK_TRUE(envelope["payload"].is_null());
    CT_CHECK_EQ(envelope["raw"]["event_type"].get<std::string>(), std::string("alert"));
}

void test_suricata_rejections() {
    probe::connector::UlidGenerator generator;
    EnvelopeBuilder builder = make_builder(generator);
    BuiltEvent event;
    std::string error;
    CT_CHECK_EQ(static_cast<int>(builder.build_suricata_alert(
                    R"({"timestamp":"2026-12-25T12:34:56.789Z","event_type":"dns"})", event,
                    error)),
                static_cast<int>(EnvelopeStatus::kNotAlert));
    CT_CHECK_EQ(static_cast<int>(builder.build_suricata_alert(R"({"timestamp":"x"})", event,
                                                              error)),
                static_cast<int>(EnvelopeStatus::kInvalidRecord));
    CT_CHECK_EQ(static_cast<int>(builder.build_suricata_alert("not-json", event, error)),
                static_cast<int>(EnvelopeStatus::kInvalidRecord));

    // alert 缺少 timestamp：契约要求审计并丢弃，不得回退接收时刻。
    CT_CHECK_EQ(static_cast<int>(builder.build_suricata_alert(
                    R"({"event_type":"alert","community_id":"1:q"})", event, error)),
                static_cast<int>(EnvelopeStatus::kInvalidTimestamp));
    CT_CHECK_FALSE(error.empty());
    CT_CHECK_TRUE(event.value.empty());
}

void test_mapper_injection() {
    TestMapper mapper;
    probe::connector::UlidGenerator generator;
    EnvelopeBuilder builder = make_builder(generator, &mapper);
    const json record = {{"ts", 1798202096.789}, {"community_id", "1:map"}};
    BuiltEvent event;
    std::string error;
    CT_CHECK_EQ(static_cast<int>(builder.build_zeek("conn", record.dump(), event, error)),
                static_cast<int>(EnvelopeStatus::kOk));
    const json envelope = json::parse(event.value);
    CT_CHECK_TRUE(envelope["payload"].is_object());
    CT_CHECK_EQ(envelope["payload"]["class_uid"].get<int>(), 4001);
    CT_CHECK_TRUE(envelope["raw"].is_null());
    CT_CHECK_EQ(event.key, std::string("1:map"));
}

void test_raw_truncation_contract() {
    probe::connector::UlidGenerator generator;
    EnvelopeBuilder builder = make_builder(generator);
    BuiltEvent event;
    std::string error;

    // 正常大小：raw 原样保留，不写截断标记。
    const json small = {{"ts", 1798202096.789}, {"uid", "C1"}};
    CT_CHECK_EQ(static_cast<int>(builder.build_zeek("conn", small.dump(), event, error)),
                static_cast<int>(EnvelopeStatus::kOk));
    json envelope = json::parse(event.value);
    CT_CHECK_FALSE(envelope["raw"].contains(probe::connector::kRawTruncatedMarker));

    // FEAT-05 CONTRACT §6.2：raw 序列化超过 64 KiB 时 producer 必须截断并打标。
    json big = {{"ts", 1798202096.789}, {"uid", "C2"}};
    big["blob"] = std::string(80 * 1024, 'x');
    const std::size_t original_bytes = big.dump().size();
    CT_CHECK_TRUE(original_bytes > probe::connector::kRawMaxBytes);
    CT_CHECK_EQ(static_cast<int>(builder.build_zeek("conn", big.dump(), event, error)),
                static_cast<int>(EnvelopeStatus::kOk));
    envelope = json::parse(event.value);
    const json& raw = envelope["raw"];
    CT_CHECK_TRUE(raw.is_object());
    CT_CHECK_TRUE(raw.value(probe::connector::kRawTruncatedMarker, false));
    CT_CHECK_EQ(raw.value(probe::connector::kRawOriginalBytesKey, std::size_t(0)),
                original_bytes);
    CT_CHECK_EQ(raw.value(probe::connector::kRawTruncatedReasonKey, std::string()),
                std::string("raw exceeds 64KiB contract limit"));
    CT_CHECK_TRUE(raw.dump().size() <= probe::connector::kRawMaxBytes);
    CT_CHECK_TRUE(envelope["payload"].is_null());

    // 可容纳的前缀字段保留，放不下的字段被截掉（按键序，结果仍为合法 object）。
    const json mixed = {{"aaa", "keep"}, {"zzz", std::string(80 * 1024, 'y')}};
    const json capped = probe::connector::cap_raw_record(mixed);
    CT_CHECK_TRUE(capped.is_object());
    CT_CHECK_EQ(capped.value("aaa", std::string()), std::string("keep"));
    CT_CHECK_FALSE(capped.contains("zzz"));
    CT_CHECK_TRUE(capped.value(probe::connector::kRawTruncatedMarker, false));
    CT_CHECK_TRUE(capped.dump().size() <= probe::connector::kRawMaxBytes);
}

void test_partition_key() {
    CT_CHECK_EQ(probe::connector::make_partition_key("p", "1:c", "e"), std::string("1:c"));
    CT_CHECK_EQ(probe::connector::make_partition_key("p", "", "e"), std::string("p:e"));
    CT_CHECK_EQ(probe::connector::make_partition_key("", "", "e"), std::string(""));
    CT_CHECK_EQ(probe::connector::make_partition_key("p", "", ""), std::string(""));
}

}  // namespace

int main() {
    test_zeek_conn_with_community_id();
    test_zeek_key_and_ts_forms();
    test_zeek_routes_and_rejections();
    test_invalid_timestamp_rejected();
    test_suricata_alert();
    test_suricata_rejections();
    test_mapper_injection();
    test_raw_truncation_contract();
    test_partition_key();
    return connector_test::finish("connector_envelope_test");
}
