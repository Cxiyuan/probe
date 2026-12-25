#pragma once

// 配置加载（contract-v1.4.0）：默认值 -> 可选 JSON 文件 -> 命令行覆盖。

#include <cstdint>
#include <string>

#include "probe/api.hpp"
#include "probe/capture.hpp"
#include "probe/dispatch.hpp"
#include "probe/filter.hpp"
#include "probe/flow.hpp"
#include "probe/store.hpp"
#include "probe/types.hpp"

namespace probe {

inline constexpr const char* kDefaultConfigDir = "/xbits/etc";
inline constexpr const char* kDefaultConfigPath = "/xbits/etc/probe.json";
inline constexpr const char* kDefaultDbDir = "/xbits/data";
inline constexpr const char* kDefaultDbPath = "/xbits/data/filters.db";

// euid==0 返回空串；否则返回可直接写 stderr 的错误文本。校验点只依赖入参，便于单测。
std::string root_privilege_error(std::uint64_t euid);

struct PlatformConfig {
    // INetworkSystem 生产实现的 sysfs 根；默认为系统 /sys。测试/隔离环境可覆盖。
    std::string sysfs_root = "/sys";
};

struct AppConfig {
    CaptureConfig capture;
    FilterConfig filter;
    FlowConfig flow;
    StoreConfig store;
    DispatchConfig dispatch;
    ApiConfig api;
    PlatformConfig platform;
    LogLevel log_level = LogLevel::kInfo;
};

struct CliOptions {
    std::string config_path;
    bool help = false;
    bool version = false;
    bool print_config = false;
    std::string iface;
    std::string db_path;
    std::string api_host;
    std::uint16_t api_port = 0;  // 0 = 未指定
    std::string sysfs_root;
    std::string log_level;
};

// 仅显式 --config 会改变配置文件路径并跳过默认文件生成；--db 只改变 SQLite 路径，
// 不影响该判断。返回 true 时使用 kDefaultConfigPath（文件不存在则生成完整默认 JSON）。
inline bool uses_default_config_file(const CliOptions& options) noexcept {
    return options.config_path.empty();
}

// 解析命令行。失败返回 false 并写入 error（含具体选项）。
bool parse_cli(int argc, char** argv, CliOptions& options, std::string& error);

// 组装并校验最终配置（默认值 -> 文件 -> CLI）。失败返回 false。
bool load_config(const CliOptions& options, AppConfig& config, std::string& error);

// 用法文本，以换行结尾。
std::string usage_text();

// 将最终配置序列化为 JSON（用于 --print-config）。失败返回 false。
bool config_to_json(const AppConfig& config, std::string& out, std::string& error);

}  // namespace probe
