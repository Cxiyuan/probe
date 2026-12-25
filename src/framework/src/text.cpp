#include "probe/text.hpp"

#include <algorithm>

namespace probe {

std::string sanitize_utf8(const std::string& text, std::size_t max_bytes) {
    std::string out;
    out.reserve(std::min(text.size(), max_bytes));
    std::size_t index = 0;
    while (index < text.size() && out.size() < max_bytes) {
        const unsigned char byte = static_cast<unsigned char>(text[index]);
        if (byte < 0x20 || byte == 0x7f) {
            if (out.empty() || out.back() != ' ') {
                out.push_back(' ');
            }
            ++index;
            continue;
        }
        if (byte < 0x80) {
            out.push_back(static_cast<char>(byte));
            ++index;
            continue;
        }
        std::size_t length = 0;
        if (byte >= 0xc2 && byte <= 0xdf) {
            length = 2;
        } else if (byte >= 0xe0 && byte <= 0xef) {
            length = 3;
        } else if (byte >= 0xf0 && byte <= 0xf4) {
            length = 4;
        }
        bool valid = length != 0 && index + length <= text.size();
        if (valid) {
            for (std::size_t offset = 1; offset < length; ++offset) {
                if ((static_cast<unsigned char>(text[index + offset]) & 0xc0) != 0x80) {
                    valid = false;
                    break;
                }
            }
        }
        if (valid && length >= 3) {
            const unsigned char second = static_cast<unsigned char>(text[index + 1]);
            if (length == 3) {
                if (byte == 0xe0 && second < 0xa0) {  // overlong
                    valid = false;
                } else if (byte == 0xed && second > 0x9f) {  // surrogate U+D800..DFFF
                    valid = false;
                }
            } else {
                if (byte == 0xf0 && second < 0x90) {  // overlong
                    valid = false;
                } else if (byte == 0xf4 && second > 0x8f) {  // > U+10FFFF
                    valid = false;
                }
            }
        }
        if (!valid) {
            out.push_back('?');
            ++index;
            continue;
        }
        if (out.size() + length > max_bytes) {
            break;
        }
        out.append(text, index, length);
        index += length;
    }
    return out;
}

}  // namespace probe
