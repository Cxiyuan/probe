// SPK-01 writer client configuration shared by the Zeek backend and the
// Zeek-independent unit tests. Values default in C++ and may be overridden
// through the log filter's `config` table (ProbeWriter::filter_config()).

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>

namespace probe {
namespace writer {

struct UdsClientConfig {
    // Agent socket owned by probe-connector (writer is the client).
    std::string socket_path;

    // Log stream name carried in every frame ("conn", "http", ...).
    std::string stream;

    // Bounded per-stream queue. When either limit would be exceeded the
    // writer drops the new record and audits the counter; it never blocks
    // Zeek's logging thread and never touches disk.
    std::size_t queue_capacity = 8192;
    std::size_t queue_bytes = 16U * 1024U * 1024U;

    // Frames written but not yet ACKed. This bounds memory when a slow
    // connector stops reading; the queue fills and drops new records.
    std::size_t max_inflight_frames = 64;
    std::size_t max_inflight_bytes = 8U * 1024U * 1024U;

    // Reconnect backoff (exponential, capped).
    int reconnect_initial_ms = 100;
    int reconnect_max_ms = 5000;

    // Bounded non-blocking connect. Zeek's logging thread never connects.
    int connect_timeout_ms = 1000;

    // A send that cannot make progress for this long is treated as a
    // connector failure: close, requeue unacked frames, reconnect.
    int write_stall_timeout_ms = 5000;

    // SPK-04 control state file used only to leave the C state after a
    // KAFKA_UNAVAILABLE error frame. Empty disables recovery detection.
    std::string state_file;
    int state_poll_ms = 500;

    // Test seam only (never set from the script config): when set, replaces
    // ::stat() for the state file. Returning false means "cannot stat".
    std::function<bool(const std::string& path, std::int64_t& mtime_ns)>
        state_stat_hook;

    // How long DoFinish() waits for the in-memory queue and unacked frames
    // to drain before dropping them (bounded, never unbounded on shutdown).
    int flush_timeout_ms = 2000;

    // Periodic audit/stat line interval. 0 disables periodic lines (the
    // final line is always emitted).
    int audit_interval_ms = 5000;
};

// Fills defaults, applies the string map from the Zeek filter config, and
// validates ranges/paths. Returns false with a human readable error.
bool parse_client_config(const std::map<std::string, std::string>& values,
                         const std::string& stream, UdsClientConfig& out,
                         std::string& error);

// 1..255 bytes of ASCII letters/digits/'.'/'_'/'-' (same rule as connector).
bool valid_stream_name(const std::string& name) noexcept;

bool valid_absolute_path(const std::string& path) noexcept;

}  // namespace writer
}  // namespace probe
