#include "PayloadQueue.h"

#include <utility>

namespace probe {
namespace writer {

PayloadQueue::PayloadQueue(std::size_t max_count, std::size_t max_bytes)
    : max_count_(max_count), max_bytes_(max_bytes) {}

PayloadQueue::PushResult PayloadQueue::push(std::string payload) {
    const std::size_t payload_bytes = payload.size();
    const bool count_exceeded = items_.size() + 1U > max_count_;
    const bool bytes_exceeded =
        payload_bytes > max_bytes_ || bytes_ + payload_bytes > max_bytes_;
    if (count_exceeded || bytes_exceeded) {
        ++dropped_count_;
        dropped_bytes_ += payload_bytes;
        return PushResult::kFull;
    }

    bytes_ += payload_bytes;
    items_.push_back(std::move(payload));
    ++enqueued_;
    if (items_.size() > high_water_count_) {
        high_water_count_ = items_.size();
    }
    if (bytes_ > high_water_bytes_) {
        high_water_bytes_ = bytes_;
    }
    return PushResult::kOk;
}

bool PayloadQueue::pop(std::string& out) {
    if (items_.empty()) {
        return false;
    }
    out = std::move(items_.front());
    items_.pop_front();
    bytes_ -= out.size();
    return true;
}

void PayloadQueue::clear() {
    items_.clear();
    bytes_ = 0;
}

}  // namespace writer
}  // namespace probe
