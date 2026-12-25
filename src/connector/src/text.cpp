#include "probe/connector/text.hpp"

#include <algorithm>

namespace probe {
namespace connector {

std::string sanitize_text(std::string_view input, std::size_t max_len) {
    std::string out;
    out.reserve(std::min(input.size(), max_len));
    for (const char value : input) {
        if (out.size() >= max_len) {
            break;
        }
        const auto byte = static_cast<unsigned char>(value);
        if (byte < 0x20 || byte == 0x7f) {
            out.push_back(' ');
        } else {
            out.push_back(value);
        }
    }
    return out;
}

bool valid_identifier(std::string_view text, std::size_t max_len) noexcept {
    if (text.empty() || text.size() > max_len) {
        return false;
    }
    for (const char value : text) {
        const bool allowed = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                             (value >= '0' && value <= '9') || value == '.' || value == '_' ||
                             value == '-';
        if (!allowed) {
            return false;
        }
    }
    return true;
}

}  // namespace connector
}  // namespace probe
