#include "canonical.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>

namespace probe {
namespace store_internal {
namespace {

bool is_digit(char ch) noexcept {
    return ch >= '0' && ch <= '9';
}

// 点分十进制，"a.b.c.d" 全部为 0..255 且无前导零。
bool parse_ipv4_strict(const std::string& text, std::uint32_t& out) noexcept {
    std::uint32_t value = 0;
    std::size_t index = 0;
    for (int part = 0; part < 4; ++part) {
        const std::size_t start = index;
        std::uint32_t octet = 0;
        while (index < text.size() && is_digit(text[index])) {
            octet = octet * 10u + static_cast<std::uint32_t>(text[index] - '0');
            if (octet > 255u) {
                return false;
            }
            ++index;
        }
        const std::size_t digits = index - start;
        if (digits == 0 || digits > 3) {
            return false;
        }
        if (digits > 1 && text[start] == '0') {
            return false;
        }
        value = (value << 8) | octet;
        if (part < 3) {
            if (index >= text.size() || text[index] != '.') {
                return false;
            }
            ++index;
        } else if (index != text.size()) {
            return false;
        }
    }
    out = value;
    return true;
}

bool parse_prefix_strict(const std::string& text, std::uint32_t& out) noexcept {
    if (text.empty() || text.size() > 2) {
        return false;
    }
    if (text.size() > 1 && text[0] == '0') {
        return false;
    }
    std::uint32_t value = 0;
    for (char ch : text) {
        if (!is_digit(ch)) {
            return false;
        }
        value = value * 10u + static_cast<std::uint32_t>(ch - '0');
    }
    if (value < 1u || value > 32u) {
        return false;
    }
    out = value;
    return true;
}

}  // namespace

bool is_canonical_cidr(const std::string& text) noexcept {
    if (text == "any") {
        return true;
    }
    const std::size_t slash = text.find('/');
    if (slash == std::string::npos || text.find('/', slash + 1) != std::string::npos) {
        return false;
    }
    std::uint32_t address = 0;
    if (!parse_ipv4_strict(text.substr(0, slash), address)) {
        return false;
    }
    std::uint32_t prefix_length = 0;
    if (!parse_prefix_strict(text.substr(slash + 1), prefix_length)) {
        return false;
    }
    const std::uint32_t mask = 0xFFFFFFFFu << (32u - prefix_length);
    // 规范形式要求 host 位已清零。
    return (address & mask) == address;
}

bool is_canonical_proto(std::uint8_t proto) noexcept {
    return proto == kAnyProto || proto == kTcpProto || proto == kUdpProto;
}

bool is_canonical_rule(const Rule& rule) noexcept {
    return is_canonical_cidr(rule.src_cidr) && is_canonical_cidr(rule.dst_cidr) &&
           is_canonical_proto(rule.proto);
}

std::string utc_now_iso8601_ms() {
    const auto now = std::chrono::system_clock::now();
    const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(
                            now.time_since_epoch())
                            .count();
    const std::time_t seconds = static_cast<std::time_t>(millis / 1000);
    std::tm utc{};
    gmtime_r(&seconds, &utc);
    const int remainder = static_cast<int>(millis % 1000);
    // 缓冲区按 GCC -Wformat-truncation 的最坏情况（各字段取 int 全域）留足：78 + 1。
    char buffer[80];
    std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min,
                  utc.tm_sec, remainder);
    return std::string(buffer);
}

}  // namespace store_internal
}  // namespace probe
