#pragma once

// SPK-03 §3：event_id 全局唯一、可去重；SPK-04 §10.4 要求生成算法在实现前定值。
// connector v1 采用 ULID（48 位毫秒时间 + 80 位随机数，Crockford Base32，26 字符）：
//   - 单 probe 内单调递增（同一毫秒内随机部分 +1），便于按 id 排序/排查；
//   - 80 位随机在单 probe 生命周期内碰撞概率可忽略；
//   - FEAT-05 若改用 UUIDv7，只需要替换本接口实现，envelope 不变。
//
// 生成器线程安全（多个 UDS reader 线程并发调用）。

#include <cstdint>
#include <mutex>
#include <random>
#include <string>

namespace probe {
namespace connector {

class UlidGenerator {
public:
    UlidGenerator();
    ~UlidGenerator() = default;

    UlidGenerator(const UlidGenerator&) = delete;
    UlidGenerator& operator=(const UlidGenerator&) = delete;

    std::string next();

    // 测试可注入固定随机源；正常路径不用。
    void seed_for_test(std::uint64_t seed);

private:
    void fill_random_locked();

    std::mutex mutex_;
    std::mt19937_64 rng_;
    std::uint64_t last_ms_ = 0;
    std::uint8_t random_[10] = {};
    bool have_last_ = false;
};

}  // namespace connector
}  // namespace probe
