// filter 模块内部工具实现（规范化算法见 docs/interfaces/01-rule-model.md 1.3）。

#include "rule_text.hpp"

#include <cctype>

namespace probe {
namespace filter_internal {
namespace {

bool equals_ignore_case(const std::string& text, const char* lower_literal) noexcept {
    std::size_t index = 0;
    for (; index < text.size(); ++index) {
        const char expected = lower_literal[index];
        if (expected == '\0') {
            return false;
        }
        const char actual = static_cast<char>(
            std::tolower(static_cast<unsigned char>(text[index])));
        if (actual != expected) {
            return false;
        }
    }
    return lower_literal[index] == '\0';
}

std::uint32_t mask_of(std::uint32_t prefix_length) noexcept {
    if (prefix_length == 0) {
        return 0u;
    }
    if (prefix_length >= 32) {
        return 0xFFFFFFFFu;
    }
    return 0xFFFFFFFFu << (32u - prefix_length);
}

std::uint32_t prefix_of(std::uint32_t mask) noexcept {
    std::uint32_t length = 0;
    while (length < 32) {
        if ((mask & (0x80000000u >> length)) == 0u) {
            break;
        }
        ++length;
    }
    return length;
}

// 严格点分十进制：每段 1..3 位数字、0..255、不接受前导零（"010" 有歧义）。
bool parse_ipv4(const std::string& text, std::uint32_t& out) noexcept {
    std::uint32_t value = 0;
    std::size_t index = 0;
    for (int part = 0; part < 4; ++part) {
        const std::size_t start = index;
        std::uint32_t octet = 0;
        while (index < text.size() && text[index] >= '0' && text[index] <= '9') {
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

// 前缀长度 0..32，不接受前导零与空串。
bool parse_prefix_length(const std::string& text, std::uint32_t& out) noexcept {
    if (text.empty() || text.size() > 2) {
        return false;
    }
    std::uint32_t value = 0;
    for (char ch : text) {
        if (ch < '0' || ch > '9') {
            return false;
        }
        value = value * 10u + static_cast<std::uint32_t>(ch - '0');
    }
    if (text.size() > 1 && text[0] == '0') {
        return false;
    }
    if (value > 32) {
        return false;
    }
    out = value;
    return true;
}

}  // namespace

bool is_ascii_space(char ch) noexcept {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

bool trim_field(const std::string& text, std::string& out) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && is_ascii_space(text[begin])) {
        ++begin;
    }
    while (end > begin && is_ascii_space(text[end - 1])) {
        --end;
    }
    for (std::size_t index = begin; index < end; ++index) {
        if (is_ascii_space(text[index])) {
            return false;
        }
    }
    out.assign(text, begin, end - begin);
    return true;
}

std::string format_cidr(std::uint32_t net, std::uint32_t mask) {
    if (mask == 0u) {
        return std::string("any");
    }
    std::string text;
    text.reserve(18);
    for (int shift = 24; shift >= 0; shift -= 8) {
        const std::uint32_t octet = (net >> static_cast<unsigned>(shift)) & 0xFFu;
        text += std::to_string(octet);
        text += '.';
    }
    text.pop_back();
    text += '/';
    text += std::to_string(prefix_of(mask));
    return text;
}

bool parse_cidr(const std::string& text, std::string& canonical, std::string& error) {
    if (text.empty()) {
        error = "empty address";
        return false;
    }
    const std::size_t slash = text.find('/');
    if (slash != std::string::npos && text.find('/', slash + 1) != std::string::npos) {
        error = "multiple '/' in CIDR";
        return false;
    }
    const std::string address_text = slash == std::string::npos ? text : text.substr(0, slash);
    if (equals_ignore_case(address_text, "any")) {
        if (slash != std::string::npos) {
            error = "any must not carry a prefix length";
            return false;
        }
        canonical = "any";
        return true;
    }
    std::uint32_t address = 0;
    if (!parse_ipv4(address_text, address)) {
        error = "invalid IPv4 address (IPv6 and octets with leading zeros are not supported)";
        return false;
    }
    std::uint32_t prefix_length = 32;
    if (slash != std::string::npos) {
        if (!parse_prefix_length(text.substr(slash + 1), prefix_length)) {
            error = "invalid prefix length (expected 0..32)";
            return false;
        }
    }
    const std::uint32_t mask = mask_of(prefix_length);
    canonical = format_cidr(address & mask, mask);
    return true;
}

bool cidr_to_netmask(const std::string& canonical, std::uint32_t& net, std::uint32_t& mask) {
    if (canonical == "any") {
        net = 0;
        mask = 0;
        return true;
    }
    std::string renormalized;
    std::string error;
    if (!parse_cidr(canonical, renormalized, error)) {
        return false;
    }
    if (renormalized != canonical) {
        return false;
    }
    const std::size_t slash = canonical.find('/');
    if (slash == std::string::npos) {
        return false;
    }
    std::uint32_t address = 0;
    if (!parse_ipv4(canonical.substr(0, slash), address)) {
        return false;
    }
    std::uint32_t prefix_length = 0;
    if (!parse_prefix_length(canonical.substr(slash + 1), prefix_length)) {
        return false;
    }
    mask = mask_of(prefix_length);
    net = address & mask;
    return net == address;
}

bool parse_port(const std::string& text, std::uint16_t& port, std::string& error) {
    if (equals_ignore_case(text, "any")) {
        port = 0;
        return true;
    }
    if (text.empty()) {
        error = "empty port";
        return false;
    }
    std::uint32_t value = 0;
    for (char ch : text) {
        if (ch < '0' || ch > '9') {
            error = "port must be a decimal integer or \"any\" (port ranges and names are not supported)";
            return false;
        }
        value = value * 10u + static_cast<std::uint32_t>(ch - '0');
        if (value > 65535u) {
            error = "port out of range (expected 1..65535)";
            return false;
        }
    }
    if (value == 0u) {
        error = "port 0 is not allowed; use \"any\"";
        return false;
    }
    port = static_cast<std::uint16_t>(value);
    return true;
}

bool parse_proto(const std::string& text, std::uint8_t& proto, std::string& error) {
    if (equals_ignore_case(text, "any")) {
        proto = kAnyProto;
        return true;
    }
    if (equals_ignore_case(text, "tcp")) {
        proto = kTcpProto;
        return true;
    }
    if (equals_ignore_case(text, "udp")) {
        proto = kUdpProto;
        return true;
    }
    error = "protocol must be any, tcp or udp";
    return false;
}

}  // namespace filter_internal
}  // namespace probe
