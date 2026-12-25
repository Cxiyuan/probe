#pragma once

// connector 内部 Unix socket 工具：监听、接受、发送。
//
// 数据 UDS（SPK-01/02）与控制 UDS（SPK-04）共用。
// - 监听前只删除“确认为 socket”的旧路径，绝不覆盖普通文件。
// - 监听 socket 权限 0660；父目录不存在时创建 0755。
// - 客户端 send 设置 SNDTIMEO，慢读者不会无限阻塞状态广播。

#include <cstddef>
#include <string>

namespace probe {
namespace connector {
namespace internal {

bool ensure_socket_parent(const std::string& path, std::string& error);

class UnixListener {
public:
    UnixListener() = default;
    ~UnixListener();

    UnixListener(const UnixListener&) = delete;
    UnixListener& operator=(const UnixListener&) = delete;

    bool open(const std::string& path, std::string& error);
    void close() noexcept;

    int fd() const noexcept { return fd_; }

    // poll 等待 timeout_ms；返回已连接 fd（调用方负责关闭），超时返回 -1。
    // 监听已关闭/不可用时返回 -1 并在 error 中给出原因。
    int accept_one(int timeout_ms, std::string& error);

private:
    int fd_ = -1;
    std::string path_;
};

// 循环写直到 size 字节发送完成；失败返回 false。使用 MSG_NOSIGNAL。
bool send_all(int fd, const char* data, std::size_t size) noexcept;

void set_send_timeout(int fd, int milliseconds) noexcept;

// 阻塞读取（EINTR 重试）。返回 >0 读到的字节数，0=EOF，-1=错误/EAGAIN。
long read_some(int fd, void* buffer, std::size_t size) noexcept;

}  // namespace internal
}  // namespace connector
}  // namespace probe
