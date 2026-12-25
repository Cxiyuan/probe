// SPK-01 §4/§4.1 wire format shared by the writer plugin and its tests.
//
// Request (writer -> connector, type=0x01 DATA):
//   len u32 | ver u8=1 | type u8 | seq u64 | stream_len u16 | stream |
//   plen u32 | payload (JSON object, no newline)
// Response (connector -> writer):
//   len u32 | ver u8=1 | type u8 (0x02 ACK / 0x03 ERROR) | seq u64 | epoch u64 |
//   code u16 | mlen u16 | message
//
// All integers are big-endian. Request frame limit is 1 MiB, response limit
// is 8 KiB. seq is strictly increasing within one connection and resets on
// reconnect. This file has no Zeek dependency so the codec can be tested in
// plain C++ and reused outside the plugin.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace probe {
namespace writer {

inline constexpr std::uint8_t kProtocolVersion = 1;
inline constexpr std::uint8_t kFrameTypeData = 0x01;
inline constexpr std::uint8_t kFrameTypeAck = 0x02;
inline constexpr std::uint8_t kFrameTypeError = 0x03;

inline constexpr std::size_t kMaxRequestFrameBytes = 1024U * 1024U;
inline constexpr std::size_t kMaxResponseFrameBytes = 8U * 1024U;
inline constexpr std::size_t kMaxStreamNameBytes = 255;
inline constexpr std::size_t kMaxResponseMessageBytes = 512;
inline constexpr std::size_t kResponseHeaderBytes = 22;

enum class ErrorCode : std::uint16_t {
    kOk = 0,
    kKafkaUnavailable = 1,
    kBackpressure = 2,
    kInternal = 3,
    kProtocol = 4,
    kConnectorStopping = 5,
};

const char* error_code_name(ErrorCode code) noexcept;

struct ResponseFrame {
    std::uint8_t type = kFrameTypeAck;
    std::uint64_t seq = 0;
    std::uint64_t epoch = 0;
    ErrorCode code = ErrorCode::kOk;
    std::string message;
};

// Encodes one DATA frame into `out` (including the 4-byte length prefix).
// Returns false with `error` when stream/payload is invalid or the frame
// would exceed the 1 MiB request limit.
bool encode_request_frame(std::uint64_t seq, std::string_view stream,
                          std::string_view payload, std::string& out, std::string& error);

// Incremental response decoder. append() bytes as they arrive and call
// next() until it returns kNeedMore. A framing violation returns kError and
// the caller must close the connection (the stream is no longer aligned).
class ResponseParser {
public:
    enum class Status { kNeedMore, kFrame, kError };

    void append(std::string_view data);
    Status next(ResponseFrame& frame, std::string& error);

    std::size_t buffered_bytes() const noexcept { return buffer_.size(); }
    void reset() noexcept { buffer_.clear(); }

private:
    std::string buffer_;
};

}  // namespace writer
}  // namespace probe
