#pragma once

// connector 输入缓冲：有界 count 队列，只有一个消费者（publisher）。
// 满时 try_push 返回 false，由调用方显式回执 BACKPRESSURE/丢弃并审计；
// 绝不阻塞 UDS reader 无限增长，也不反压 capture（writer 侧还有自己的有界队列）。

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>

namespace probe {
namespace connector {
namespace internal {

struct QueuedEvent {
    std::string topic;
    std::string key;
    std::string value;
    std::string event_type;
};

class EventQueue {
public:
    explicit EventQueue(std::size_t capacity);

    bool try_push(QueuedEvent event);

    // 等待至多 timeout；返回 false 表示超时或队列已 close 且为空。
    bool wait_pop(QueuedEvent& out, std::chrono::milliseconds timeout);

    bool empty() const;
    std::size_t size() const;
    std::size_t capacity() const noexcept { return capacity_; }

    // 清空并返回被丢弃的条数（C 状态/停机超时）。
    std::size_t drain();
    void close();

private:
    mutable std::mutex mutex_;
    std::condition_variable not_empty_;
    std::deque<QueuedEvent> items_;
    std::size_t capacity_;
    bool closed_ = false;
};

}  // namespace internal
}  // namespace connector
}  // namespace probe
