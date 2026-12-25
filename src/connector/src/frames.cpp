#include "probe/connector/frames.hpp"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <sys/socket.h>

#include <nlohmann/json.hpp>

#include "probe/connector/text.hpp"

namespace probe {
namespace connector {
namespace {

void append_u8(std::string& out, std::uint8_t value) {
    out.push_back(static_cast<char>(value));
}

void append_u16(std::string& out, std::uint16_t value) {
    out.push_back(static_cast<char>((value >> 8) & 0xffU));
    out.push_back(static_cast<char>(value & 0xffU));
}

void append_u32(std::string& out, std::uint32_t value) {
    out.push_back(static_cast<char>((value >> 24) & 0xffU));
    out.push_back(static_cast<char>((value >> 16) & 0xffU));
    out.push_back(static_cast<char>((value >> 8) & 0xffU));
    out.push_back(static_cast<char>(value & 0xffU));
}

void append_u64(std::string& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((value >> static_cast<unsigned>(shift)) & 0xffU));
    }
}

std::uint16_t read_u16(const std::uint8_t* data) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[0]) << 8) |
                                      static_cast<std::uint16_t>(data[1]));
}

std::uint32_t read_u32(const std::uint8_t* data) noexcept {
    return (static_cast<std::uint32_t>(data[0]) << 24) |
           (static_cast<std::uint32_t>(data[1]) << 16) |
           (static_cast<std::uint32_t>(data[2]) << 8) | static_cast<std::uint32_t>(data[3]);
}

std::uint64_t read_u64(const std::uint8_t* data) noexcept {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) | static_cast<std::uint64_t>(data[i]);
    }
    return value;
}

ReadStatus read_exact(int fd, std::uint8_t* buffer, std::size_t size) {
    std::size_t offset = 0;
    while (offset < size) {
        const ssize_t received = ::recv(fd, buffer + offset, size - offset, 0);
        if (received > 0) {
            offset += static_cast<std::size_t>(received);
            continue;
        }
        if (received == 0) {
            return ReadStatus::kEof;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            // 半帧超时不能当可重试：返回 IO 错误，由调用方关闭连接避免错位。
            return offset == 0 ? ReadStatus::kTimeout : ReadStatus::kIoError;
        }
        return ReadStatus::kIoError;
    }
    return ReadStatus::kOk;
}

bool write_all(int fd, const std::string& data) noexcept {
    std::size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t sent =
            ::send(fd, data.data() + offset, data.size() - offset, MSG_NOSIGNAL);
        if (sent > 0) {
            offset += static_cast<std::size_t>(sent);
            continue;
        }
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

bool parse_json_object(const std::string& payload, std::string& error) {
    if (payload.empty()) {
        error = "payload is empty";
        return false;
    }
    const nlohmann::json parsed =
        nlohmann::json::parse(payload.begin(), payload.end(), nullptr, false);
    if (parsed.is_discarded()) {
        error = "payload is not valid JSON";
        return false;
    }
    if (!parsed.is_object()) {
        error = "payload must be a JSON object";
        return false;
    }
    return true;
}

std::string make_response(std::uint64_t epoch, std::uint8_t type, std::uint64_t seq,
                          ErrorCode code, const std::string& message) {
    const std::string text = sanitize_text(message, kMaxResponseMessageBytes);
    if (text.size() + 22 > kMaxResponseFrameBytes) {
        return {};
    }
    std::string body;
    body.reserve(22 + text.size());
    append_u8(body, kProtocolVersion);
    append_u8(body, type);
    append_u64(body, seq);
    append_u64(body, epoch);
    append_u16(body, static_cast<std::uint16_t>(code));
    append_u16(body, static_cast<std::uint16_t>(text.size()));
    body.append(text);
    std::string frame;
    frame.reserve(4 + body.size());
    append_u32(frame, static_cast<std::uint32_t>(body.size()));
    frame.append(body);
    return frame;
}

}  // namespace

const char* error_code_name(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::kOk:
            return "OK";
        case ErrorCode::kKafkaUnavailable:
            return "KAFKA_UNAVAILABLE";
        case ErrorCode::kBackpressure:
            return "BACKPRESSURE";
        case ErrorCode::kInternal:
            return "INTERNAL";
        case ErrorCode::kProtocol:
            return "PROTOCOL";
        case ErrorCode::kConnectorStopping:
            return "CONNECTOR_STOPPING";
    }
    return "UNKNOWN";
}

ReadStatus read_request_frame(int fd, std::size_t max_frame_bytes, RequestFrame& frame,
                              ErrorCode& code, std::string& message, bool& seq_valid) {
    frame = RequestFrame{};
    code = ErrorCode::kProtocol;
    message.clear();
    seq_valid = false;

    std::uint8_t length_bytes[4] = {};
    const ReadStatus length_status = read_exact(fd, length_bytes, sizeof(length_bytes));
    if (length_status != ReadStatus::kOk) {
        return length_status;
    }
    const std::uint32_t length = read_u32(length_bytes);
    if (length < kRequestMinimumLen || length > max_frame_bytes) {
        message = "invalid request frame length " + std::to_string(length) +
                  " (limit " + std::to_string(max_frame_bytes) + ")";
        return ReadStatus::kProtocol;
    }

    std::vector<std::uint8_t> body(length);
    const ReadStatus body_status = read_exact(fd, body.data(), body.size());
    if (body_status != ReadStatus::kOk) {
        return body_status;
    }

    const std::uint8_t version = body[0];
    const std::uint8_t type = body[1];
    frame.seq = read_u64(body.data() + 2);
    seq_valid = true;
    if (version != kProtocolVersion) {
        message = "unsupported protocol version " + std::to_string(version);
        return ReadStatus::kProtocol;
    }
    if (type != kFrameTypeData) {
        message = "unexpected frame type " + std::to_string(type);
        return ReadStatus::kProtocol;
    }
    const std::uint16_t stream_len = read_u16(body.data() + 10);
    if (stream_len == 0 || stream_len > kMaxStreamNameBytes ||
        static_cast<std::size_t>(15) + stream_len >= body.size()) {
        message = "invalid stream length " + std::to_string(stream_len);
        return ReadStatus::kProtocol;
    }
    const std::size_t stream_offset = 12;
    frame.stream.assign(reinterpret_cast<const char*>(body.data() + stream_offset), stream_len);
    if (!valid_identifier(frame.stream, kMaxStreamNameBytes)) {
        message = "invalid stream name";
        return ReadStatus::kProtocol;
    }
    const std::size_t plen_offset = stream_offset + stream_len;
    if (plen_offset + 4 > body.size()) {
        message = "truncated payload length";
        return ReadStatus::kProtocol;
    }
    const std::uint32_t plen = read_u32(body.data() + plen_offset);
    if (plen == 0 || plen_offset + 4 + plen != body.size()) {
        message = "payload length does not match frame length";
        return ReadStatus::kProtocol;
    }
    const std::size_t payload_offset = plen_offset + 4;
    frame.payload.assign(reinterpret_cast<const char*>(body.data() + payload_offset), plen);
    std::string json_error;
    if (!parse_json_object(frame.payload, json_error)) {
        message = json_error;
        return ReadStatus::kProtocol;
    }
    return ReadStatus::kOk;
}

ReadStatus read_response_frame(int fd, std::size_t max_frame_bytes, ResponseFrame& frame,
                               std::string& message) {
    frame = ResponseFrame{};
    message.clear();

    std::uint8_t length_bytes[4] = {};
    const ReadStatus length_status = read_exact(fd, length_bytes, sizeof(length_bytes));
    if (length_status != ReadStatus::kOk) {
        return length_status;
    }
    const std::uint32_t length = read_u32(length_bytes);
    if (length < 22 || length > max_frame_bytes) {
        message = "invalid response frame length " + std::to_string(length);
        return ReadStatus::kProtocol;
    }
    std::vector<std::uint8_t> body(length);
    const ReadStatus body_status = read_exact(fd, body.data(), body.size());
    if (body_status != ReadStatus::kOk) {
        return body_status;
    }
    if (body[0] != kProtocolVersion) {
        message = "unsupported response protocol version";
        return ReadStatus::kProtocol;
    }
    frame.type = body[1];
    frame.seq = read_u64(body.data() + 2);
    frame.epoch = read_u64(body.data() + 10);
    const std::uint16_t code = read_u16(body.data() + 18);
    const std::uint16_t mlen = read_u16(body.data() + 20);
    if (frame.type != kFrameTypeAck && frame.type != kFrameTypeError) {
        message = "unexpected response frame type";
        return ReadStatus::kProtocol;
    }
    if (code > static_cast<std::uint16_t>(ErrorCode::kConnectorStopping)) {
        message = "unknown response error code " + std::to_string(code);
        return ReadStatus::kProtocol;
    }
    if (22 + static_cast<std::size_t>(mlen) != body.size()) {
        message = "response message length does not match frame";
        return ReadStatus::kProtocol;
    }
    frame.code = static_cast<ErrorCode>(code);
    frame.message.assign(reinterpret_cast<const char*>(body.data() + 22), mlen);
    return ReadStatus::kOk;
}

std::string encode_request_frame(std::uint64_t seq, const std::string& stream,
                                 const std::string& payload) {
    if (stream.empty() || stream.size() > kMaxStreamNameBytes || payload.empty()) {
        return {};
    }
    if (!valid_identifier(stream, kMaxStreamNameBytes)) {
        return {};
    }
    const std::size_t body_size = 16 + stream.size() + payload.size();
    if (body_size > kMaxRequestFrameBytes) {
        return {};
    }
    std::string body;
    body.reserve(body_size);
    append_u8(body, kProtocolVersion);
    append_u8(body, kFrameTypeData);
    append_u64(body, seq);
    append_u16(body, static_cast<std::uint16_t>(stream.size()));
    body.append(stream);
    append_u32(body, static_cast<std::uint32_t>(payload.size()));
    body.append(payload);

    std::string frame;
    frame.reserve(4 + body.size());
    append_u32(frame, static_cast<std::uint32_t>(body.size()));
    frame.append(body);
    return frame;
}

std::string encode_response_frame(std::uint64_t epoch, std::uint8_t type, std::uint64_t seq,
                                  ErrorCode code, const std::string& message) {
    if (type != kFrameTypeAck && type != kFrameTypeError) {
        return {};
    }
    return make_response(epoch, type, seq, code, message);
}

bool send_request_frame(int fd, std::uint64_t seq, const std::string& stream,
                        const std::string& payload, std::string& error) {
    const std::string frame = encode_request_frame(seq, stream, payload);
    if (frame.empty()) {
        error = "invalid request frame (stream/payload too large or invalid)";
        return false;
    }
    if (!write_all(fd, frame)) {
        error = "failed to send request frame";
        return false;
    }
    return true;
}

bool send_response_frame(int fd, std::uint64_t epoch, std::uint8_t type, std::uint64_t seq,
                         ErrorCode code, const std::string& message) {
    const std::string frame = encode_response_frame(epoch, type, seq, code, message);
    if (frame.empty()) {
        return false;
    }
    return write_all(fd, frame);
}

}  // namespace connector
}  // namespace probe
