// Bounded record queue used by UdsClient. Not thread-safe: UdsClient owns it
// under its state mutex. Drop-new is deliberate: evicting the oldest record
// would silently break per-stream ordering.

#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>

namespace probe {
namespace writer {

class PayloadQueue {
public:
    PayloadQueue(std::size_t max_count, std::size_t max_bytes);

    enum class PushResult { kOk, kFull };

    PushResult push(std::string payload);
    bool pop(std::string& out);

    bool empty() const noexcept { return items_.empty(); }
    std::size_t count() const noexcept { return items_.size(); }
    std::size_t bytes() const noexcept { return bytes_; }

    std::size_t max_count() const noexcept { return max_count_; }
    std::size_t max_bytes() const noexcept { return max_bytes_; }

    std::uint64_t enqueued() const noexcept { return enqueued_; }
    std::uint64_t dropped_count() const noexcept { return dropped_count_; }
    std::uint64_t dropped_bytes() const noexcept { return dropped_bytes_; }
    std::size_t high_water_count() const noexcept { return high_water_count_; }
    std::size_t high_water_bytes() const noexcept { return high_water_bytes_; }

    void clear();

private:
    std::deque<std::string> items_;
    std::size_t max_count_ = 0;
    std::size_t max_bytes_ = 0;
    std::size_t bytes_ = 0;
    std::size_t high_water_count_ = 0;
    std::size_t high_water_bytes_ = 0;
    std::uint64_t enqueued_ = 0;
    std::uint64_t dropped_count_ = 0;
    std::uint64_t dropped_bytes_ = 0;
};

}  // namespace writer
}  // namespace probe
