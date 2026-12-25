// ULID / 时间映射 / 文本脱敏 单元测试（SPK-03 §3、SPK-04 §1.1）。

#include <algorithm>
#include <cstdint>
#include <string>

#include "probe/connector/text.hpp"
#include "probe/connector/time_util.hpp"
#include "probe/connector/ulid.hpp"
#include "test_support.hpp"

namespace {

constexpr char kUlidAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

bool valid_ulid(const std::string& text) {
    if (text.size() != 26) {
        return false;
    }
    return std::all_of(text.begin(), text.end(), [](char value) {
        return std::string(kUlidAlphabet).find(value) != std::string::npos;
    });
}

void test_ulid() {
    probe::connector::UlidGenerator generator;
    generator.seed_for_test(12345);
    std::string previous;
    for (int i = 0; i < 200; ++i) {
        const std::string id = generator.next();
        CT_CHECK_TRUE(valid_ulid(id));
        if (!previous.empty()) {
            CT_CHECK_TRUE(id > previous);
        }
        previous = id;
    }
}

void test_time_conversions() {
    std::int64_t millis = 0;
    CT_CHECK_TRUE(probe::connector::zeek_ts_to_epoch_ms(1798202096.789, millis));
    CT_CHECK_EQ(millis, static_cast<std::int64_t>(1798202096789));

    CT_CHECK_TRUE(
        probe::connector::parse_rfc3339_ms("2026-12-25T12:34:56.789Z", millis));
    CT_CHECK_EQ(millis, static_cast<std::int64_t>(1798202096789));
    CT_CHECK_TRUE(
        probe::connector::parse_rfc3339_ms("2026-12-25T20:34:56.789+08:00", millis));
    CT_CHECK_EQ(millis, static_cast<std::int64_t>(1798202096789));
    CT_CHECK_TRUE(
        probe::connector::parse_rfc3339_ms("2026-12-25T12:34:56.789123Z", millis));
    CT_CHECK_EQ(millis, static_cast<std::int64_t>(1798202096789));
    CT_CHECK_TRUE(probe::connector::parse_rfc3339_ms("2026-12-25T12:34:56Z", millis));
    CT_CHECK_EQ(millis, static_cast<std::int64_t>(1798202096000));

    CT_CHECK_FALSE(probe::connector::parse_rfc3339_ms("not-a-timestamp", millis));
    CT_CHECK_FALSE(probe::connector::parse_rfc3339_ms("2026-12-25T12:34:56", millis));
    CT_CHECK_FALSE(probe::connector::parse_rfc3339_ms("2026-02-30T00:00:00Z", millis));
    CT_CHECK_FALSE(probe::connector::zeek_ts_to_epoch_ms(-1.0, millis));

    CT_CHECK_EQ(probe::connector::format_rfc3339_ms(0),
                std::string("1970-01-01T00:00:00.000Z"));
    CT_CHECK_EQ(probe::connector::format_rfc3339_ms(1798202096789),
                std::string("2026-12-25T12:34:56.789Z"));
    CT_CHECK_TRUE(probe::connector::parse_rfc3339_ms(
                      probe::connector::format_rfc3339_ms(1798202096789), millis) &&
                  millis == 1798202096789);
}

void test_text_helpers() {
    CT_CHECK_EQ(probe::connector::sanitize_text("a\nb\tc", 16), std::string("a b c"));
    CT_CHECK_EQ(probe::connector::sanitize_text("abcdef", 3), std::string("abc"));
    CT_CHECK_EQ(probe::connector::sanitize_text(std::string(10, '\0'), 5).size(),
                static_cast<std::size_t>(5));

    CT_CHECK_TRUE(probe::connector::valid_identifier("probe-01", 64));
    CT_CHECK_TRUE(probe::connector::valid_identifier("zeek.conn_1", 64));
    CT_CHECK_FALSE(probe::connector::valid_identifier("", 64));
    CT_CHECK_FALSE(probe::connector::valid_identifier("has space", 64));
    CT_CHECK_FALSE(probe::connector::valid_identifier(std::string(65, 'a'), 64));
}

}  // namespace

int main() {
    test_ulid();
    test_time_conversions();
    test_text_helpers();
    return connector_test::finish("connector_util_test");
}
