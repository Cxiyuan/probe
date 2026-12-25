#pragma once

// SPK-01 §4/§4.1 线协议（已冻结）：
//
// 请求（writer -> connector，type=0x01 DATA）：
//   len u32 | ver u8=1 | type u8 | seq u64 | stream_len u16 | stream | plen u32 | payload
// 响应（connector -> writer）：
//   len u32 | ver u8=1 | type u8 (0x02 ACK / 0x03 ERROR) | seq u64 | epoch u64 |
//   code u16 | mlen u16 | message
//
// 所有整数大端。请求 len 上限 1 MiB，响应上限 8 KiB；超限/非法长度关闭连接并审计。
// seq 单连接严格递增（重连后重置）；event 去重靠 event_id，不靠 seq。
// 错误码：0 OK、1 KAFKA_UNAVAILABLE、2 BACKPRESSURE、3 INTERNAL、4 PROTOCOL、
// 5 CONNECTOR_STOPPING。

#include <cstddef>
#include <cstdint>
#include <string>

namespace probe {
namespace connector {

inline constexpr std::uint8_t kProtocolVersion = 1;
inline constexpr std::uint8_t kFrameTypeData = 0x01;
inline constexpr std::uint8_t kFrameTypeAck = 0x02;
inline constexpr std::uint8_t kFrameTypeError = 0x03;

inline constexpr std::size_t kMaxRequestFrameBytes = 1024 * 1024;
inline constexpr std::size_t kMaxResponseFrameBytes = 8 * 1024;
inline constexpr std::size_t kMaxStreamNameBytes = 255;
inline constexpr std::size_t kMaxResponseMessageBytes = 512;
inline constexpr std::size_t kRequestMinimumLen = 16 + 1 + 1;  // header + 1 字节 stream + 1 字节 payload

enum class ErrorCode : std::uint16_t {
    kOk = 0,
    kKafkaUnavailable = 1,
    kBackpressure = 2,
    kInternal = 3,
    kProtocol = 4,
    kConnectorStopping = 5,
};

const char* error_code_name(ErrorCode code) noexcept;

enum class ReadStatus : std::uint8_t {
    kOk = 0,
    kEof,
    kTimeout,
    kIoError,
    kProtocol,
};

struct RequestFrame {
    std::uint64_t seq = 0;
    std::string stream;
    std::string payload;
};

struct ResponseFrame {
    std::uint8_t type = kFrameTypeAck;
    std::uint64_t seq = 0;
    std::uint64_t epoch = 0;
    ErrorCode code = ErrorCode::kOk;
    std::string message;
};

// 从 fd 读一个完整请求帧。协议错误时 code/message 已填充，seq_valid 表示可否安全回显 seq。
// fd 应处于阻塞模式；shutdown(fd) 会让阻塞 read 返回（kEof/kIoError）。
ReadStatus read_request_frame(int fd, std::size_t max_frame_bytes, RequestFrame& frame,
                              ErrorCode& code, std::string& message, bool& seq_valid);

// 读一个响应帧（writer/mock 客户端与单测使用）。不允许 ACK/ERROR 之外的 type。
ReadStatus read_response_frame(int fd, std::size_t max_frame_bytes, ResponseFrame& frame,
                               std::string& message);

// 发送请求帧（测试 fixture / mock writer 使用）。payload 必须是单条 JSON 记录。
bool send_request_frame(int fd, std::uint64_t seq, const std::string& stream,
                        const std::string& payload, std::string& error);

// 发送响应帧；message 会被脱敏并限长。返回 false 表示发送失败（调用方应关闭连接）。
bool send_response_frame(int fd, std::uint64_t epoch, std::uint8_t type, std::uint64_t seq,
                         ErrorCode code, const std::string& message);

// 供测试构造/解析使用；生产路径直接用上面的 socket 函数。
std::string encode_request_frame(std::uint64_t seq, const std::string& stream,
                                 const std::string& payload);
std::string encode_response_frame(std::uint64_t epoch, std::uint8_t type, std::uint64_t seq,
                                  ErrorCode code, const std::string& message);

}  // namespace connector
}  // namespace probe
