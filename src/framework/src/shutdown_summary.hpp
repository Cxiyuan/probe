#pragma once

// 停机摘要的纯格式化函数：App::log_summary 与框架单测共用。
// 只依赖 StatsSnapshot，不依赖 App/模块工厂，便于 framework 单测链接。

#include <cstddef>
#include <sstream>
#include <string>

#include "probe/stats.hpp"

namespace probe {

inline std::string format_shutdown_summary(const StatsSnapshot& snapshot) {
    std::ostringstream out;
    out << "summary: captured " << snapshot.captured.packets << " pkt/" << snapshot.captured.bytes
        << " B, matched " << snapshot.matched.packets << ", filtered_out "
        << snapshot.filtered_out.packets << ", accepted " << snapshot.accepted.packets
        << ", queue_drops " << snapshot.queue_drops.packets << ", all_down_drops "
        << snapshot.all_down_drops.packets;
    for (std::size_t i = 0; i < kEngineCount; ++i) {
        const auto& counters = snapshot.engines[i];
        out << "; " << engine_name(static_cast<Engine>(i)) << " sent " << counters.sent.packets
            << "/" << counters.sent.bytes << " B, send_errors "
            << counters.send_errors.packets << ", mtu_errors " << counters.mtu_errors.packets
            << ", unavailable_drops " << counters.unavailable_drops.packets;
    }
    out << "; flow new " << snapshot.flow.new_flows << ", hits " << snapshot.flow.hits
        << ", denied " << snapshot.flow.denied << ", timeouts " << snapshot.flow.timeouts
        << ", evictions " << snapshot.flow.evictions << ", capacity_drops "
        << snapshot.flow.capacity_drops << ", internal_errors "
        << snapshot.flow.internal_errors << ", active " << snapshot.flow.active_flows;
    out << "; spool " << spool_state_name(snapshot.spool.state) << ", written "
        << snapshot.spool.frames_written << " frames/" << snapshot.spool.bytes_written
        << " B, segments " << snapshot.spool.segment_count << ", queue_drops "
        << snapshot.spool.queue_drops << ", degraded_drops " << snapshot.spool.degraded_drops
        << ", write_errors " << snapshot.spool.write_errors << ", evicted_budget "
        << snapshot.spool.segments_evicted_budget << ", evicted_retention "
        << snapshot.spool.segments_evicted_retention;
    return out.str();
}

}  // namespace probe
