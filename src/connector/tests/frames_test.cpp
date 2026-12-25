// SPK-01 线协议编解码/边界测试（socketpair，无外部依赖）。

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>

#include <sys/socket.h>
#include <unistd.h>

#include "probe/connector/frames.hpp"
#include "test_support.hpp"

namespace {

using probe::connector::ErrorCode;
using probe::connector::ReadStatus;
using probe::connector::RequestFrame;
using probe::connector::ResponseFrame;

bool send_bytes(int fd, const std::string& data) {
    std::size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t sent = ::send(fd, data.data() + offset, data.size() - offset, 0);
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

ReadStatus read_request(int fd, RequestFrame& frame, ErrorCode& code, std::string& message,
                        bool& seq_valid) {
    return probe::connector::read_request_frame(fd, probe::connector::kMaxRequestFrameBytes,
                                                frame, code, message, seq_valid);
}

void test_request_roundtrip() {
    int fds[2] = {-1, -1};
    CT_CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    std::string error;
    CT_CHECK_TRUE(probe::connector::send_request_frame(
        fds[0], 7, "conn", R"({"ts":1798202096.789,"uid":"C1"})", error));

    RequestFrame frame;
    ErrorCode code = ErrorCode::kProtocol;
    std::string message;
    bool seq_valid = false;
    CT_CHECK_EQ(read_request(fds[1], frame, code, message, seq_valid), ReadStatus::kOk);
    CT_CHECK_EQ(frame.seq, static_cast<std::uint64_t>(7));
    CT_CHECK_EQ(frame.stream, std::string("conn"));
    CT_CHECK_TRUE(frame.payload.find("\"uid\":\"C1\"") != std::string::npos);
    CT_CHECK_TRUE(seq_valid);

    ::close(fds[0]);
    ::close(fds[1]);
}

void test_encode_rejects_invalid() {
    CT_CHECK_TRUE(probe::connector::encode_request_frame(1, "", R"({"a":1})").empty());
    CT_CHECK_TRUE(probe::connector::encode_request_frame(1, "bad stream", R"({"a":1})").empty());
    CT_CHECK_TRUE(probe::connector::encode_request_frame(1, "conn", "").empty());
    const std::string huge(probe::connector::kMaxRequestFrameBytes, 'x');
    CT_CHECK_TRUE(probe::connector::encode_request_frame(1, "conn", huge).empty());
}

void test_bad_version() {
    int fds[2] = {-1, -1};
    CT_CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    std::string bytes = probe::connector::encode_request_frame(3, "conn", R"({"a":1})");
    CT_CHECK_FALSE(bytes.empty());
    bytes[4] = 9;  // body[0] = version
    CT_CHECK_TRUE(send_bytes(fds[0], bytes));

    RequestFrame frame;
    ErrorCode code = ErrorCode::kProtocol;
    std::string message;
    bool seq_valid = false;
    CT_CHECK_EQ(read_request(fds[1], frame, code, message, seq_valid), ReadStatus::kProtocol);
    // seq 在版本检查之前解析，可安全回显。
    CT_CHECK_TRUE(seq_valid);
    CT_CHECK_EQ(frame.seq, static_cast<std::uint64_t>(3));
    CT_CHECK_TRUE(message.find("protocol version") != std::string::npos);

    ::close(fds[0]);
    ::close(fds[1]);
}

void test_bad_type_and_payload() {
    {
        int fds[2] = {-1, -1};
        CT_CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
        std::string bytes = probe::connector::encode_request_frame(1, "conn", R"({"a":1})");
        bytes[5] = static_cast<char>(probe::connector::kFrameTypeAck);
        CT_CHECK_TRUE(send_bytes(fds[0], bytes));
        RequestFrame frame;
        ErrorCode code = ErrorCode::kProtocol;
        std::string message;
        bool seq_valid = false;
        CT_CHECK_EQ(read_request(fds[1], frame, code, message, seq_valid),
                    ReadStatus::kProtocol);
        ::close(fds[0]);
        ::close(fds[1]);
    }
    {
        int fds[2] = {-1, -1};
        CT_CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
        const std::string bytes =
            probe::connector::encode_request_frame(2, "conn", "not-json");
        CT_CHECK_TRUE(send_bytes(fds[0], bytes));
        RequestFrame frame;
        ErrorCode code = ErrorCode::kProtocol;
        std::string message;
        bool seq_valid = false;
        CT_CHECK_EQ(read_request(fds[1], frame, code, message, seq_valid),
                    ReadStatus::kProtocol);
        CT_CHECK_TRUE(message.find("JSON") != std::string::npos);
        ::close(fds[0]);
        ::close(fds[1]);
    }
}

void test_length_limits() {
    int fds[2] = {-1, -1};
    CT_CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    const char too_large[] = {static_cast<char>(0xff), static_cast<char>(0xff),
                              static_cast<char>(0xff), static_cast<char>(0xff)};
    CT_CHECK_TRUE(send_bytes(fds[0], std::string(too_large, sizeof(too_large))));
    RequestFrame frame;
    ErrorCode code = ErrorCode::kProtocol;
    std::string message;
    bool seq_valid = false;
    CT_CHECK_EQ(read_request(fds[1], frame, code, message, seq_valid), ReadStatus::kProtocol);
    CT_CHECK_TRUE(message.find("invalid request frame length") != std::string::npos);
    ::close(fds[0]);
    ::close(fds[1]);
}

void test_eof() {
    int fds[2] = {-1, -1};
    CT_CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    ::close(fds[0]);
    RequestFrame frame;
    ErrorCode code = ErrorCode::kProtocol;
    std::string message;
    bool seq_valid = false;
    CT_CHECK_EQ(read_request(fds[1], frame, code, message, seq_valid), ReadStatus::kEof);
    ::close(fds[1]);
}

void test_response_roundtrip() {
    int fds[2] = {-1, -1};
    CT_CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    const std::string bytes = probe::connector::encode_response_frame(
        42, probe::connector::kFrameTypeError, 9, ErrorCode::kKafkaUnavailable,
        "kafka\nunavailable");
    CT_CHECK_FALSE(bytes.empty());
    CT_CHECK_TRUE(send_bytes(fds[0], bytes));

    ResponseFrame frame;
    std::string message;
    CT_CHECK_EQ(probe::connector::read_response_frame(fds[1],
                                                      probe::connector::kMaxResponseFrameBytes,
                                                      frame, message),
                ReadStatus::kOk);
    CT_CHECK_EQ(frame.type, probe::connector::kFrameTypeError);
    CT_CHECK_EQ(frame.epoch, static_cast<std::uint64_t>(42));
    CT_CHECK_EQ(frame.seq, static_cast<std::uint64_t>(9));
    CT_CHECK_EQ(static_cast<int>(frame.code), static_cast<int>(ErrorCode::kKafkaUnavailable));
    CT_CHECK_TRUE(frame.message.find('\n') == std::string::npos);

    ::close(fds[0]);
    ::close(fds[1]);
}

void test_response_message_truncated() {
    const std::string long_message(2000, 'a');
    const std::string bytes = probe::connector::encode_response_frame(
        1, probe::connector::kFrameTypeError, 1, ErrorCode::kInternal, long_message);
    CT_CHECK_FALSE(bytes.empty());

    int fds[2] = {-1, -1};
    CT_CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    CT_CHECK_TRUE(send_bytes(fds[0], bytes));
    ResponseFrame frame;
    std::string message;
    CT_CHECK_EQ(probe::connector::read_response_frame(fds[1],
                                                      probe::connector::kMaxResponseFrameBytes,
                                                      frame, message),
                ReadStatus::kOk);
    CT_CHECK_TRUE(frame.message.size() <= probe::connector::kMaxResponseMessageBytes);
    ::close(fds[0]);
    ::close(fds[1]);
}

void test_error_names() {
    CT_CHECK_EQ(std::string(probe::connector::error_code_name(ErrorCode::kOk)), "OK");
    CT_CHECK_EQ(std::string(probe::connector::error_code_name(ErrorCode::kKafkaUnavailable)),
                "KAFKA_UNAVAILABLE");
    CT_CHECK_EQ(std::string(probe::connector::error_code_name(ErrorCode::kBackpressure)),
                "BACKPRESSURE");
    CT_CHECK_EQ(std::string(probe::connector::error_code_name(ErrorCode::kProtocol)),
                "PROTOCOL");
    CT_CHECK_EQ(std::string(probe::connector::error_code_name(ErrorCode::kConnectorStopping)),
                "CONNECTOR_STOPPING");
}

}  // namespace

int main() {
    test_request_roundtrip();
    test_encode_rejects_invalid();
    test_bad_version();
    test_bad_type_and_payload();
    test_length_limits();
    test_eof();
    test_response_roundtrip();
    test_response_message_truncated();
    test_error_names();
    return connector_test::finish("connector_frames_test");
}
