#include "Protocol.h"

#include <cstdint>

#include "Config.h"

namespace probe {
namespace writer {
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

std::uint16_t read_u16(const char* data) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(
                                           static_cast<unsigned char>(data[0]))
                                       << 8) |
                                      static_cast<std::uint16_t>(
                                          static_cast<unsigned char>(data[1])));
}

std::uint32_t read_u32(const char* data) noexcept {
    return (static_cast<std::uint32_t>(static_cast<unsigned char>(data[0])) << 24) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[1])) << 16) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[2])) << 8) |
           static_cast<std::uint32_t>(static_cast<unsigned char>(data[3]));
}

std::uint64_t read_u64(const char* data) noexcept {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) |
                static_cast<std::uint64_t>(static_cast<unsigned char>(data[i]));
    }
    return value;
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

bool encode_request_frame(std::uint64_t seq, std::string_view stream,
                          std::string_view payload, std::string& out, std::string& error) {
    out.clear();
    if (stream.empty() || stream.size() > kMaxStreamNameBytes) {
        error = "stream name must be 1..255 bytes";
        return false;
    }
    if (!valid_stream_name(std::string(stream))) {
        error = "stream name contains characters outside [A-Za-z0-9._-]";
        return false;
    }
    if (payload.empty()) {
        error = "payload must not be empty";
        return false;
    }
    const std::size_t body_size = 16U + stream.size() + payload.size();
    if (body_size > kMaxRequestFrameBytes) {
        error = "request frame exceeds 1 MiB";
        return false;
    }

    std::string body;
    body.reserve(body_size);
    append_u8(body, kProtocolVersion);
    append_u8(body, kFrameTypeData);
    append_u64(body, seq);
    append_u16(body, static_cast<std::uint16_t>(stream.size()));
    body.append(stream.data(), stream.size());
    append_u32(body, static_cast<std::uint32_t>(payload.size()));
    body.append(payload.data(), payload.size());

    out.reserve(4U + body.size());
    append_u32(out, static_cast<std::uint32_t>(body.size()));
    out.append(body);
    return true;
}

void ResponseParser::append(std::string_view data) { buffer_.append(data.data(), data.size()); }

ResponseParser::Status ResponseParser::next(ResponseFrame& frame, std::string& error) {
    error.clear();
    if (buffer_.size() < 4U) {
        return Status::kNeedMore;
    }

    const std::uint32_t length = read_u32(buffer_.data());
    if (length < kResponseHeaderBytes || length > kMaxResponseFrameBytes) {
        error = "invalid response frame length " + std::to_string(length);
        return Status::kError;
    }
    if (buffer_.size() < 4U + length) {
        return Status::kNeedMore;
    }

    const char* body = buffer_.data() + 4U;
    const std::uint8_t version = static_cast<std::uint8_t>(body[0]);
    const std::uint8_t type = static_cast<std::uint8_t>(body[1]);
    if (version != kProtocolVersion) {
        error = "unsupported response protocol version " + std::to_string(version);
        return Status::kError;
    }
    if (type != kFrameTypeAck && type != kFrameTypeError) {
        error = "unexpected response frame type " + std::to_string(type);
        return Status::kError;
    }
    const std::uint16_t raw_code = read_u16(body + 18);
    if (raw_code > static_cast<std::uint16_t>(ErrorCode::kConnectorStopping)) {
        error = "unknown response error code " + std::to_string(raw_code);
        return Status::kError;
    }
    const ErrorCode code = static_cast<ErrorCode>(raw_code);
    if (type == kFrameTypeAck && code != ErrorCode::kOk) {
        error = "ACK frame carries a non-OK error code";
        return Status::kError;
    }
    if (type == kFrameTypeError && code == ErrorCode::kOk) {
        error = "ERROR frame carries code OK";
        return Status::kError;
    }
    const std::uint16_t message_length = read_u16(body + 20);
    if (kResponseHeaderBytes + static_cast<std::size_t>(message_length) !=
        static_cast<std::size_t>(length)) {
        error = "response message length does not match frame length";
        return Status::kError;
    }

    frame.type = type;
    frame.seq = read_u64(body + 2);
    frame.epoch = read_u64(body + 10);
    frame.code = code;
    frame.message.assign(body + kResponseHeaderBytes, message_length);

    buffer_.erase(0, 4U + length);
    return Status::kFrame;
}

}  // namespace writer
}  // namespace probe
