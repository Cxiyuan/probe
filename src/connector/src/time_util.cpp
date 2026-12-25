#include "probe/connector/time_util.hpp"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <limits>

namespace probe {
namespace connector {
namespace {

constexpr std::int64_t kMaxRfc3339EpochMs = 253402300799999;  // 9999-12-31T23:59:59.999Z

bool parse_fixed_digits(std::string_view text, std::size_t offset, std::size_t count,
                        int& out) noexcept {
    if (offset + count > text.size()) {
        return false;
    }
    int value = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const char c = text[offset + i];
        if (c < '0' || c > '9') {
            return false;
        }
        value = value * 10 + (c - '0');
    }
    out = value;
    return true;
}

bool is_leap_year(int year) noexcept {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

int days_in_month(int year, int month) noexcept {
    static constexpr int kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month < 1 || month > 12) {
        return 0;
    }
    if (month == 2 && is_leap_year(year)) {
        return 29;
    }
    return kDays[month - 1];
}

std::int64_t floor_div(std::int64_t value, std::int64_t divisor) noexcept {
    std::int64_t quotient = value / divisor;
    const std::int64_t remainder = value % divisor;
    if (remainder != 0 && ((remainder < 0) != (divisor < 0))) {
        --quotient;
    }
    return quotient;
}

}  // namespace

std::int64_t system_now_ms() {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

std::uint64_t monotonic_now_ms() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
    return millis < 0 ? 0 : static_cast<std::uint64_t>(millis);
}

bool zeek_ts_to_epoch_ms(double ts_seconds, std::int64_t& out_ms) {
    if (!std::isfinite(ts_seconds) || ts_seconds < 0.0) {
        return false;
    }
    const double ms = ts_seconds * 1000.0;
    if (!std::isfinite(ms) || ms > static_cast<double>(kMaxRfc3339EpochMs)) {
        return false;
    }
    out_ms = static_cast<std::int64_t>(std::llround(ms));
    return true;
}

bool parse_rfc3339_ms(std::string_view text, std::int64_t& out_ms) {
    if (text.size() < 20) {
        return false;
    }
    int year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    if (!parse_fixed_digits(text, 0, 4, year) || !parse_fixed_digits(text, 5, 2, month) ||
        !parse_fixed_digits(text, 8, 2, day)) {
        return false;
    }
    const char date_separator = text[4];
    const char time_separator = text[7];
    const char t_separator = text[10];
    if (date_separator != '-' || time_separator != '-' ||
        (t_separator != 'T' && t_separator != 't')) {
        return false;
    }
    if (!parse_fixed_digits(text, 11, 2, hour) || !parse_fixed_digits(text, 14, 2, minute) ||
        !parse_fixed_digits(text, 17, 2, second)) {
        return false;
    }
    if (text[13] != ':' || text[16] != ':') {
        return false;
    }
    if (year < 1970 || year > 9999 || month < 1 || month > 12 || day < 1 ||
        day > days_in_month(year, month) || hour > 23 || minute > 59 || second > 59) {
        return false;
    }

    std::size_t position = 19;
    int millis = 0;
    if (position < text.size() && text[position] == '.') {
        ++position;
        int digits = 0;
        int fraction = 0;
        while (position < text.size() && text[position] >= '0' && text[position] <= '9') {
            if (digits < 3) {
                fraction = fraction * 10 + (text[position] - '0');
            }
            ++digits;
            ++position;
        }
        if (digits == 0) {
            return false;
        }
        for (int i = digits; i < 3; ++i) {
            fraction *= 10;
        }
        millis = fraction;
    }
    if (position >= text.size()) {
        return false;
    }

    int offset_seconds = 0;
    const char zone = text[position];
    if (zone == 'Z' || zone == 'z') {
        if (position + 1 != text.size()) {
            return false;
        }
    } else if (zone == '+' || zone == '-') {
        ++position;
        int offset_hour = 0;
        int offset_minute = 0;
        if (position + 2 <= text.size() &&
            parse_fixed_digits(text, position, 2, offset_hour)) {
            position += 2;
            if (position < text.size() && text[position] == ':') {
                ++position;
            }
            if (position + 2 > text.size() ||
                !parse_fixed_digits(text, position, 2, offset_minute)) {
                return false;
            }
            position += 2;
        } else {
            return false;
        }
        if (position != text.size() || offset_hour > 23 || offset_minute > 59) {
            return false;
        }
        offset_seconds = offset_hour * 3600 + offset_minute * 60;
        if (zone == '-') {
            offset_seconds = -offset_seconds;
        }
    } else {
        return false;
    }

    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    const std::time_t utc = ::timegm(&tm);
    if (utc == static_cast<std::time_t>(-1)) {
        return false;
    }
    const std::int64_t epoch_seconds = static_cast<std::int64_t>(utc) - offset_seconds;
    if (epoch_seconds < 0 || epoch_seconds > kMaxRfc3339EpochMs / 1000) {
        return false;
    }
    out_ms = epoch_seconds * 1000 + millis;
    return true;
}

std::string format_rfc3339_ms(std::int64_t epoch_ms) {
    const std::int64_t seconds = floor_div(epoch_ms, 1000);
    const std::int64_t millis = epoch_ms - seconds * 1000;
    std::tm utc{};
    const std::time_t when = static_cast<std::time_t>(seconds);
    if (::gmtime_r(&when, &utc) == nullptr) {
        return "1970-01-01T00:00:00.000Z";
    }
    char buffer[96];
    std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min,
                  utc.tm_sec, static_cast<int>(millis));
    return std::string(buffer);
}

}  // namespace connector
}  // namespace probe
