// probe-connector 进程入口（FEAT-04 WP5）。
//
// 退出码：
//   0  正常停机（SIGINT/SIGTERM）
//   2  配置/命令行错误或初始化失败
//   其它 run() 透传（保留给后续阶段）

#include <cstdio>
#include <exception>
#include <string>
#include <utility>

#include "probe/connector/app.hpp"
#include "probe/connector/config.hpp"

#ifndef PROBE_VERSION
#define PROBE_VERSION "unknown"
#endif

int main(int argc, char** argv) {
    probe::connector::CliOptions options;
    std::string error;
    if (!probe::connector::parse_cli(argc, argv, options, error)) {
        std::fprintf(stderr, "probe-connector: %s\n\n%s", error.c_str(),
                     probe::connector::usage_text().c_str());
        return 2;
    }
    if (options.help) {
        std::fputs(probe::connector::usage_text().c_str(), stdout);
        return 0;
    }
    if (options.version) {
        std::printf("probe-connector %s\n", PROBE_VERSION);
        return 0;
    }
    if (!options.check_config_path.empty()) {
        if (!probe::connector::check_config_file(options.check_config_path, error)) {
            std::fprintf(stderr, "probe-connector: check-config failed: %s\n", error.c_str());
            return 2;
        }
        std::printf("%s: ok\n", options.check_config_path.c_str());
        return 0;
    }

    probe::connector::ConnectorConfig config;
    if (!probe::connector::load_config(options, config, error)) {
        std::fprintf(stderr, "probe-connector: %s\n", error.c_str());
        return 2;
    }

    if (options.print_config) {
        std::string json;
        if (!probe::connector::config_to_json(config, json, error)) {
            std::fprintf(stderr, "probe-connector: %s\n", error.c_str());
            return 2;
        }
        std::fputs(json.c_str(), stdout);
        return 0;
    }

    try {
        probe::connector::ConnectorApp app(std::move(config));
        return app.run();
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "probe-connector: fatal: %s\n", ex.what());
        return 2;
    } catch (...) {
        std::fprintf(stderr, "probe-connector: fatal: unknown exception\n");
        return 2;
    }
}
