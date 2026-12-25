#include "event_queue.hpp"

#include <utility>

namespace probe {
namespace connector {
namespace internal {

EventQueue::EventQueue(std::size_t capacity) : capacity_(capacity == 0 ? 1 : capacity) {}

bool EventQueue::try_push(QueuedEvent event) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (closed_ || items_.size() >= capacity_) {
            return false;
        }
        items_.push_back(std::move(event));
    }
    not_empty_.notify_one();
    return true;
}

bool EventQueue::wait_pop(QueuedEvent& out, std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(mutex_);
    const bool ready = not_empty_.wait_for(lock, timeout,
                                           [this]() { return closed_ || !items_.empty(); });
    if (!ready || items_.empty()) {
        return false;
    }
    out = std::move(items_.front());
    items_.pop_front();
    return true;
}

bool EventQueue::empty() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return items_.empty();
}

std::size_t EventQueue::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return items_.size();
}

std::size_t EventQueue::drain() {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::size_t count = items_.size();
    items_.clear();
    return count;
}

void EventQueue::close() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
    }
    not_empty_.notify_all();
}

}  // namespace internal
}  // namespace connector
}  // namespace probe
