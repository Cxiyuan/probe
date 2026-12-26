// connector 控制状态观测实现（FEAT-06a / contract-v1.5.0，FEAT-06b 抽取共享）。
//
// 仅读 connector 原子写的状态文件；Kafka 状态只从控制状态派生，不代表真实
// broker 探活。读取/解析的每个降级分支都返回可展示的 detail，且绝不抛异常。

#include "probe/connector_state.hpp"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <exception>
#include <fstream>
#include <limits>
#include <string>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "nlohmann/json.hpp"
#include "probe/text.hpp"

namespace probe {
namespace {

using Json = nlohmann::json;

constexpr std::size_t kMaxConnectorStateBytes = 8192;
constexpr std::size_t kMaxConnectorStateNesting = 32;
constexpr std::size_t kMaxReasonBytes = 200;

std::string trim_whitespace(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = text.find_last_not_of(" \t\r\n");
    return text.substr(first, last - first + 1);
}

std::string read_boot_id_file() {
    std::ifstream input("/proc/sys/kernel/random/boot_id");
    if (!input) {
        return {};
    }
    std::string line;
    std::getline(input, line);
    return trim_whitespace(line);
}

std::int64_t clock_ms(clockid_t clock_id) {
    struct timespec now {};
    if (::clock_gettime(clock_id, &now) != 0) {
        return 0;
    }
    return static_cast<std::int64_t>(now.tv_sec) * 1000 +
           static_cast<std::int64_t>(now.tv_nsec) / 1000000;
}

enum class FileReadStatus {
    kOk,
    kMissing,
    kReadError,
    kNotRegular,
    kTooLarge,
};

// 有界读取：只接受普通文件，大小上限 8 KiB，O_NONBLOCK 避免路径被换成 FIFO 时
// 阻塞调用线程。文件在 fstat 后仍可能增长，read 循环继续按上限截断。
FileReadStatus read_bounded_regular_file(const std::string& path, std::string& content,
                                         std::string& error) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        const int saved = errno;
        if (saved == ENOENT) {
            return FileReadStatus::kMissing;
        }
        error = std::string("open: ") + std::strerror(saved);
        return FileReadStatus::kReadError;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0) {
        const int saved = errno;
        (void)::close(fd);
        error = std::string("fstat: ") + std::strerror(saved);
        return FileReadStatus::kReadError;
    }
    if (!S_ISREG(info.st_mode)) {
        (void)::close(fd);
        return FileReadStatus::kNotRegular;
    }
    if (info.st_size < 0 ||
        static_cast<std::uint64_t>(info.st_size) > kMaxConnectorStateBytes) {
        (void)::close(fd);
        return FileReadStatus::kTooLarge;
    }
    std::string data;
    data.reserve(static_cast<std::size_t>(info.st_size));
    char buffer[4096];
    while (true) {
        const ssize_t read_bytes = ::read(fd, buffer, sizeof(buffer));
        if (read_bytes > 0) {
            data.append(buffer, static_cast<std::size_t>(read_bytes));
            if (data.size() > kMaxConnectorStateBytes) {
                (void)::close(fd);
                return FileReadStatus::kTooLarge;
            }
            continue;
        }
        if (read_bytes == 0) {
            break;
        }
        const int saved = errno;
        if (saved == EINTR) {
            continue;
        }
        (void)::close(fd);
        error = std::string("read: ") + std::strerror(saved);
        return FileReadStatus::kReadError;
    }
    if (::close(fd) != 0) {
        error = std::string("close: ") + std::strerror(errno);
        return FileReadStatus::kReadError;
    }
    content = std::move(data);
    return FileReadStatus::kOk;
}

// 解析前的低成本护栏：nlohmann 没有嵌套深度上限，8 KiB 的深嵌套数组可能耗尽栈。
bool json_nesting_within_limit(const std::string& text, std::size_t limit) {
    std::size_t depth = 0;
    bool in_string = false;
    bool escaped = false;
    for (const char character : text) {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (character == '\\') {
                escaped = true;
            } else if (character == '"') {
                in_string = false;
            }
            continue;
        }
        if (character == '"') {
            in_string = true;
        } else if (character == '{' || character == '[') {
            if (depth >= limit) {
                return false;
            }
            ++depth;
        } else if (character == '}' || character == ']') {
            if (depth > 0) {
                --depth;
            }
        }
    }
    return true;
}

bool json_u64_field(const Json& object, const char* key, std::uint64_t& out) {
    if (!object.contains(key)) {
        return false;
    }
    const Json& value = object.at(key);
    if (value.is_number_unsigned()) {
        out = value.get<std::uint64_t>();
        return true;
    }
    if (value.is_number_integer()) {
        const std::int64_t signed_value = value.get<std::int64_t>();
        if (signed_value < 0) {
            return false;
        }
        out = static_cast<std::uint64_t>(signed_value);
        return true;
    }
    return false;
}

bool json_string_field(const Json& object, const char* key, std::string& out) {
    if (!object.contains(key)) {
        return false;
    }
    const Json& value = object.at(key);
    if (!value.is_string()) {
        return false;
    }
    out = value.get<std::string>();
    return true;
}

}  // namespace

ConnectorObservation observe_connector_state(const ConnectorStateConfig& config) {
    ConnectorObservation observation;
    observation.enabled = config.enabled;
    if (!config.enabled) {
        observation.detail =
            "connector state observation is disabled (connector_state.enabled=false)";
        return observation;
    }

    auto degrade = [&observation](std::string next_state, std::string detail, bool warn) {
        observation.state = std::move(next_state);
        observation.detail = std::move(detail);
        if (warn) {
            observation.audit_level = LogLevel::kWarn;
            observation.audit = observation.detail;
        }
        return observation;
    };

    std::string text;
    std::string read_error;
    const FileReadStatus read_status =
        read_bounded_regular_file(config.state_file, text, read_error);
    switch (read_status) {
        case FileReadStatus::kMissing:
            return degrade("unavailable",
                           "connector state file not found: " + config.state_file, false);
        case FileReadStatus::kReadError:
            return degrade("unavailable",
                           "cannot read connector state file: " + read_error, true);
        case FileReadStatus::kNotRegular:
            return degrade("unavailable",
                           "connector state path is not a regular file: " + config.state_file,
                           true);
        case FileReadStatus::kTooLarge:
            return degrade("unknown",
                           "connector state file exceeds 8192 bytes: " + config.state_file, true);
        case FileReadStatus::kOk:
            break;
    }

    // vendored nlohmann 把 raw NUL 当作 end_of_input：若不做前置拒绝，
    // “合法 JSON + NUL + 垃圾字节”会被 strict 解析当作完整文档接受。
    if (text.find('\0') != std::string::npos) {
        return degrade("unknown", "connector state file contains NUL bytes", true);
    }
    if (!json_nesting_within_limit(text, kMaxConnectorStateNesting)) {
        return degrade("unknown", "connector state file nesting exceeds 32 levels", true);
    }
    Json document;
    try {
        document = Json::parse(text, nullptr, false);
    } catch (const std::exception&) {
        return degrade("unknown", "connector state file could not be parsed", true);
    }
    if (document.is_discarded() || !document.is_object()) {
        return degrade("unknown", "connector state file is not a valid JSON object", true);
    }

    std::string reported_state;
    std::string boot_id;
    std::string reason;
    std::uint64_t epoch = 0;
    std::uint64_t pid = 0;
    std::uint64_t updated_monotonic_ms = 0;
    if (!json_string_field(document, "state", reported_state) ||
        (reported_state != "A" && reported_state != "C")) {
        return degrade("unknown", "connector state file has an invalid state (expected A or C)",
                       true);
    }
    if (!json_u64_field(document, "epoch", epoch)) {
        return degrade("unknown", "connector state file has a missing or invalid epoch", true);
    }
    if (!json_u64_field(document, "pid", pid) || pid == 0 ||
        pid > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return degrade("unknown", "connector state file has a missing or invalid pid", true);
    }
    if (!json_string_field(document, "boot_id", boot_id) || boot_id.empty()) {
        return degrade("unknown", "connector state file has a missing or invalid boot_id", true);
    }
    if (!json_u64_field(document, "updated_monotonic_ms", updated_monotonic_ms) ||
        updated_monotonic_ms == 0) {
        return degrade("unknown",
                       "connector state file has a missing or invalid updated_monotonic_ms",
                       true);
    }
    if (!json_string_field(document, "reason", reason)) {
        return degrade("unknown", "connector state file has a missing or invalid reason", true);
    }

    observation.last_state = reported_state;
    observation.has_epoch = true;
    observation.epoch = epoch;
    observation.has_pid = true;
    observation.pid = static_cast<std::int64_t>(pid);
    observation.has_reason = true;
    observation.reason = sanitize_utf8(reason, kMaxReasonBytes);

    const std::string local_boot = read_boot_id_file();
    if (local_boot.empty()) {
        return degrade("unknown",
                       "cannot read local boot id; connector state freshness is unverifiable",
                       true);
    }
    if (boot_id != local_boot) {
        return degrade("unknown",
                       "connector state boot_id does not match the running kernel; "
                       "stale state ignored",
                       true);
    }
    if (updated_monotonic_ms >
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return degrade("unknown",
                       "connector state updated_monotonic_ms is out of range", true);
    }
    const std::int64_t now_monotonic = clock_ms(CLOCK_MONOTONIC);
    const std::int64_t now_real = clock_ms(CLOCK_REALTIME);
    if (now_monotonic <= 0 || now_real <= 0) {
        return degrade("unknown",
                       "monotonic clock is unavailable; connector state freshness is "
                       "unverifiable",
                       true);
    }
    const std::int64_t updated_monotonic =
        static_cast<std::int64_t>(updated_monotonic_ms);
    if (updated_monotonic > now_monotonic) {
        return degrade("unknown",
                       "connector state updated_monotonic_ms is in the future; state ignored",
                       true);
    }
    const std::int64_t age_ms = now_monotonic - updated_monotonic;
    observation.has_age = true;
    observation.age_ms = age_ms;
    observation.has_updated_at = true;
    observation.updated_at_ms = now_real - age_ms;
    if (age_ms > static_cast<std::int64_t>(config.stale_ms)) {
        return degrade("unknown",
                       "connector state is stale: age_ms=" + std::to_string(age_ms) +
                           ", stale_ms=" + std::to_string(config.stale_ms),
                       true);
    }
    observation.state = reported_state;
    observation.stale = false;
    observation.detail = "connector state file is fresh";
    return observation;
}

}  // namespace probe
