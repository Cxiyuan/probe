#include <csignal>
#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>

#include <pthread.h>
#include <signal.h>
#include <unistd.h>

#include "app.hpp"
#include "probe/config.hpp"
#include "probe/types.hpp"
#include "probe/version.hpp"

int main(int argc, char** argv) {
    probe::CliOptions cli;
    std::string error;
    if (!probe::parse_cli(argc, argv, cli, error)) {
        std::fprintf(stderr, "error: %s\n\n%s", error.c_str(), probe::usage_text().c_str());
        return 2;
    }
    if (cli.help) {
        std::fputs(probe::usage_text().c_str(), stdout);
        return 0;
    }
    if (cli.version) {
        std::printf("probe %s (contract %s)\n", PROBE_VERSION, probe::kContractVersion);
        return 0;
    }

    // --check-config 只做解析/校验：不要求 root，不创建 /xbits 目录，不打开 SQLite。
    if (!cli.check_config_path.empty()) {
        if (!probe::check_config_file(cli.check_config_path, error)) {
            std::fprintf(stderr, "error: %s\n", error.c_str());
            return 2;
        }
        std::printf("config ok: %s\n", cli.check_config_path.c_str());
        return 0;
    }

    // 必须在创建 /xbits 目录、打开 SQLite 之前校验 root。
    const std::string root_error =
        probe::root_privilege_error(static_cast<std::uint64_t>(::geteuid()));
    if (!root_error.empty()) {
        std::fprintf(stderr, "error: %s\n", root_error.c_str());
        return 1;
    }

    probe::AppConfig config;
    if (!probe::load_config(cli, config, error)) {
        std::fprintf(stderr, "error: %s\n", error.c_str());
        return 2;
    }
    if (cli.print_config) {
        std::string json;
        if (!probe::config_to_json(config, json, error)) {
            std::fprintf(stderr, "error: %s\n", error.c_str());
            return 2;
        }
        std::fputs(json.c_str(), stdout);
        return 0;
    }

    // 在创建任何线程之前屏蔽退出信号，由 App::run 中的主线程用 sigtimedwait 消费。
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) {
        std::fprintf(stderr, "error: failed to block shutdown signals\n");
        return 2;
    }
    std::signal(SIGPIPE, SIG_IGN);

    probe::App app(std::move(config));
    return app.run();
}
