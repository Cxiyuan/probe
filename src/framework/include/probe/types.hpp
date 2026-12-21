#pragma once

// 接口契约 contract-v1.2.1（见 docs/interfaces/02-module-contracts.md）。
// 任何修改都属于接口变更：架构框架提案 -> 产品负责确认 -> 同步功能模块与 QA链。

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace probe {

inline constexpr const char* kContractVersion = "contract-v1.2.1";

// 目标架构：仅 linux/amd64（x86-64，小端）。不提供其它架构分支。

// 一帧原始二层数据（含以太网头）。仅在 FrameSink 回调或 submit 调用期间有效，
// 调用方不得保存指针。
//
// 对齐要求：data 不保证 2/4 字节对齐。从帧中读取多字节整数必须使用
// probe/wire.hpp 的 be16/be32 等未对齐安全函数（内部 memcpy）；
// 禁止 reinterpret_cast 或直接解引用为 uint16_t/uint32_t。
struct FrameView {
    const std::uint8_t* data = nullptr;
    std::size_t size = 0;
};

inline bool frame_empty(const FrameView& frame) noexcept {
    return frame.data == nullptr || frame.size == 0;
}

// 三路分析引擎，枚举值与配置数组下标一致。
enum class Engine : std::uint8_t {
    kDpi = 0,
    kSuricata = 1,
    kZeek = 2,
};

inline constexpr std::size_t kEngineCount = 3;

inline std::size_t engine_index(Engine engine) noexcept {
    return static_cast<std::size_t>(engine);
}

inline const char* engine_name(Engine engine) noexcept {
    switch (engine) {
        case Engine::kDpi:
            return "dpi";
        case Engine::kSuricata:
            return "suricata";
        case Engine::kZeek:
            return "zeek";
    }
    return "unknown";
}

inline bool engine_from_name(const std::string& name, Engine& out) noexcept {
    if (name == "dpi") {
        out = Engine::kDpi;
        return true;
    }
    if (name == "suricata") {
        out = Engine::kSuricata;
        return true;
    }
    if (name == "zeek") {
        out = Engine::kZeek;
        return true;
    }
    return false;
}

enum class LogLevel : std::uint8_t {
    kTrace = 0,
    kDebug = 1,
    kInfo = 2,
    kWarn = 3,
    kError = 4,
};

inline const char* log_level_name(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::kTrace:
            return "trace";
        case LogLevel::kDebug:
            return "debug";
        case LogLevel::kInfo:
            return "info";
        case LogLevel::kWarn:
            return "warn";
        case LogLevel::kError:
            return "error";
    }
    return "unknown";
}

class ILogger {
public:
    virtual ~ILogger() = default;

    // 实现必须线程安全；消息不得包含换行（由实现统一追加）。
    virtual void log(LogLevel level, const std::string& message) = 0;
};

// 模块操作的统一结果。接口层不抛异常表达业务错误。
enum class OpStatus : std::uint8_t {
    kOk = 0,
    kInvalidArgument,
    kNotFound,
    kConflict,
    kStorageError,
    kLimitExceeded,
    kInternal,
};

struct OpResult {
    OpStatus status = OpStatus::kOk;
    std::string message;

    static OpResult success() { return {}; }

    static OpResult failure(OpStatus status, std::string message) {
        OpResult result;
        result.status = status;
        result.message = std::move(message);
        return result;
    }

    bool ok() const noexcept { return status == OpStatus::kOk; }
};

inline const char* op_status_name(OpStatus status) noexcept {
    switch (status) {
        case OpStatus::kOk:
            return "ok";
        case OpStatus::kInvalidArgument:
            return "invalid_argument";
        case OpStatus::kNotFound:
            return "not_found";
        case OpStatus::kConflict:
            return "conflict";
        case OpStatus::kStorageError:
            return "storage_error";
        case OpStatus::kLimitExceeded:
            return "limit_exceeded";
        case OpStatus::kInternal:
            return "internal_error";
    }
    return "unknown";
}

}  // namespace probe
