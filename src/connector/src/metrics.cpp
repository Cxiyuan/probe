#include "probe/connector/metrics.hpp"

#include "probe/connector/text.hpp"

namespace probe {
namespace connector {

void counter_add(std::atomic<std::uint64_t>& counter, std::uint64_t delta) noexcept {
    counter.fetch_add(delta, std::memory_order_relaxed);
}

void gauge_max(std::atomic<std::uint64_t>& gauge, std::uint64_t value) noexcept {
    std::uint64_t current = gauge.load(std::memory_order_relaxed);
    while (value > current &&
           !gauge.compare_exchange_weak(current, value, std::memory_order_relaxed,
                                        std::memory_order_relaxed)) {
    }
}

void LastError::set(const std::string& message, std::uint64_t monotonic_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    message_ = sanitize_text(message, 240);
    monotonic_ms_ = monotonic_ms;
}

std::string LastError::message() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return message_;
}

std::uint64_t LastError::monotonic_ms() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return monotonic_ms_;
}

}  // namespace connector
}  // namespace probe
