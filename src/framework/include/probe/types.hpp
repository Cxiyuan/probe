#pragma once

// 接口契约 contract-v1.5.0（见 src/framework/CONTRACT-v1.5.0.md）。
// v1.5.0 为加法：connector_state 配置段、health modules、stats connector/kafka 摘要。
// 任何修改都属于接口变更：架构框架提案 -> 产品负责确认 -> 同步功能模块与 QA链。

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace probe {

inline constexpr const char* kContractVersion = "contract-v1.5.0";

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
    // capture 接口索引（AF_PACKET 交付的 ifindex），用于流级筛选的 canonical key
    // 维度，避免 "any" 接口下不同网卡的相同五元组串流。手工构造/单测帧为 0，
    // 此时 flow 分类器退回 FlowConfig::session_id。
    std::uint32_t ifindex = 0;
};

inline bool frame_empty(const FrameView& frame) noexcept {
    return frame.data == nullptr || frame.size == 0;
}

// 单路分析引擎（zeek）。枚举值与配置数组下标一致。
// v1.4.0 起后端只保留 zeek，dpi/suricata 已移除。
enum class Engine : std::uint8_t {
    kZeek = 0,
};

inline constexpr std::size_t kEngineCount = 1;

inline std::size_t engine_index(Engine engine) noexcept {
    return static_cast<std::size_t>(engine);
}

inline const char* engine_name(Engine engine) noexcept {
    switch (engine) {
        case Engine::kZeek:
            return "zeek";
    }
    return "unknown";
}

inline bool engine_from_name(const std::string& name, Engine& out) noexcept {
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
