#pragma once

// 统计模块契约（contract-v1）。
// 计数口径见 docs/interfaces/02-module-contracts.md 与 03-http-api.md。

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "probe/types.hpp"

namespace probe {

struct Counter {
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
};

struct Rates {
    Counter last_1s;
    Counter last_5s;
    Counter last_60s;
};

struct EngineCounters {
    Counter sent;
    Counter send_errors;
    Counter unavailable_drops;
    Rates sent_rates;
};

struct StatsSnapshot {
    std::uint64_t uptime_ms = 0;
    Counter captured;
    Counter matched;
    Counter filtered_out;
    Counter accepted;
    Counter queue_drops;
    Counter all_down_drops;
    Rates captured_rates;
    std::array<EngineCounters, kEngineCount> engines{};
};

// 计数类接口由 capture 线程、dispatch 工作线程与 API 线程并发调用，实现必须线程安全。
// 所有 on_xxx 调用传入二层帧长度（字节，含以太网头，不含 FCS）。
class IStats {
public:
    virtual ~IStats() = default;

    virtual void on_captured(std::size_t bytes) noexcept = 0;
    virtual void on_matched(std::size_t bytes) noexcept = 0;
    virtual void on_filtered_out(std::size_t bytes) noexcept = 0;
    virtual void on_accepted(std::size_t bytes) noexcept = 0;
    virtual void on_queue_drop(std::size_t bytes) noexcept = 0;
    virtual void on_all_down_drop(std::size_t bytes) noexcept = 0;
    virtual void on_sent(Engine engine, std::size_t bytes) noexcept = 0;
    virtual void on_send_error(Engine engine, std::size_t bytes) noexcept = 0;
    virtual void on_unavailable_drop(Engine engine, std::size_t bytes) noexcept = 0;

    // 快照必须可在抓包过程中调用，不阻塞收包路径（实现自行决定采样方式）。
    virtual StatsSnapshot snapshot() const = 0;

    // 启动/停止 1Hz 采样线程，用于计算 last_1s/5s/60s 速率。可重复调用。
    virtual OpResult start_sampling() = 0;
    virtual void stop_sampling() = 0;
};

std::unique_ptr<IStats> create_stats(ILogger& logger, std::string& error);

}  // namespace probe
