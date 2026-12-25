#include "probe/connector/ulid.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>

#include <unistd.h>

#include "probe/connector/time_util.hpp"

namespace probe {
namespace connector {
namespace {

constexpr char kAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
constexpr std::size_t kUlidLength = 26;

}  // namespace

UlidGenerator::UlidGenerator() {
    std::uint64_t seed =
        static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
    seed ^= static_cast<std::uint64_t>(::getpid()) * 0x9E3779B97F4A7C15ULL;
    try {
        std::random_device device;
        seed ^= static_cast<std::uint64_t>(device()) << 32;
        seed ^= static_cast<std::uint64_t>(device());
    } catch (...) {
        (void)0;
    }
    rng_.seed(seed);
}

void UlidGenerator::seed_for_test(std::uint64_t seed) {
    std::lock_guard<std::mutex> lock(mutex_);
    rng_.seed(seed);
    have_last_ = false;
    last_ms_ = 0;
    std::memset(random_, 0, sizeof(random_));
}

void UlidGenerator::fill_random_locked() {
    const std::uint64_t high = rng_();
    const std::uint64_t low = rng_();
    std::uint8_t bytes[16];
    for (int i = 0; i < 8; ++i) {
        bytes[static_cast<std::size_t>(i)] =
            static_cast<std::uint8_t>((high >> (56 - i * 8)) & 0xffU);
        bytes[static_cast<std::size_t>(i + 8)] =
            static_cast<std::uint8_t>((low >> (56 - i * 8)) & 0xffU);
    }
    std::memcpy(random_, bytes, sizeof(random_));
}

std::string UlidGenerator::next() {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::int64_t now_signed = system_now_ms();
    const std::uint64_t now =
        now_signed < 0 ? 0 : static_cast<std::uint64_t>(now_signed);
    if (!have_last_ || now > last_ms_) {
        last_ms_ = now;
        fill_random_locked();
        have_last_ = true;
    } else {
        // 同一毫秒（或时钟回拨）：保持时间字段单调，随机部分 +1。
        for (int i = static_cast<int>(sizeof(random_)) - 1; i >= 0; --i) {
            const auto index = static_cast<std::size_t>(i);
            random_[index] = static_cast<std::uint8_t>(random_[index] + 1U);
            if (random_[index] != 0) {
                break;
            }
            if (i == 0) {
                ++last_ms_;
                fill_random_locked();
            }
        }
    }

    std::uint8_t bytes[16] = {};
    const std::uint64_t timestamp = last_ms_ & 0xFFFFFFFFFFFFULL;
    for (int i = 0; i < 6; ++i) {
        bytes[static_cast<std::size_t>(i)] =
            static_cast<std::uint8_t>((timestamp >> (40 - i * 8)) & 0xffU);
    }
    std::memcpy(bytes + 6, random_, sizeof(random_));

    std::string out(kUlidLength, '0');
    for (std::size_t i = 0; i < kUlidLength; ++i) {
        const int bit_start = static_cast<int>(i * 5) - 2;
        std::uint32_t value = 0;
        for (int bit_index = 0; bit_index < 5; ++bit_index) {
            value <<= 1;
            const int bit = bit_start + bit_index;
            if (bit >= 0) {
                const auto byte_index = static_cast<std::size_t>(bit / 8);
                const auto bit_in_byte = static_cast<unsigned>(7 - (bit % 8));
                value |= (static_cast<std::uint32_t>(bytes[byte_index]) >> bit_in_byte) & 1U;
            }
        }
        out[i] = kAlphabet[value];
    }
    return out;
}

}  // namespace connector
}  // namespace probe
