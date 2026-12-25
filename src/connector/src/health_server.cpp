#include "health_server.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

#include <httplib.h>

namespace probe {
namespace connector {
namespace internal {
namespace {

constexpr const char* kLoopbackHost = "127.0.0.1";
constexpr std::uint64_t kListenWaitMs = 3000;
constexpr std::size_t kMaxHealthRequestBytes = std::size_t{64} * 1024;

}  // namespace

struct HealthServer::Impl {
    Impl(HealthConfig config_ref, std::function<std::string()> provider, ILogger& logger_ref)
        : config(std::move(config_ref)),
          json_provider(std::move(provider)),
          logger(logger_ref) {}

    HealthConfig config;
    std::function<std::string()> json_provider;
    ILogger& logger;
    std::mutex mutex;
    std::unique_ptr<httplib::Server> server;
    std::thread thread;
    std::atomic<bool> listen_failed{false};
    std::atomic<bool> running{false};

    bool start(std::string& error) {
        std::lock_guard<std::mutex> lock(mutex);
        if (running.load(std::memory_order_relaxed)) {
            return true;
        }
        if (config.port == 0) {
            logger.log(LogLevel::kInfo, "health: disabled (health.port=0)");
            return true;
        }
        if (config.host != kLoopbackHost) {
            error = "health: host must be " + std::string(kLoopbackHost) +
                    " (loopback only)";
            return false;
        }

        server = std::make_unique<httplib::Server>();
        server->set_payload_max_length(kMaxHealthRequestBytes);
        server->set_read_timeout(5, 0);
        server->set_write_timeout(5, 0);
        server->set_exception_handler(
            [](const httplib::Request&, httplib::Response& res, std::exception_ptr) {
                res.status = 500;
                res.set_content("{\"error\":\"internal_error\"}\n",
                                "application/json; charset=utf-8");
            });
        server->Get("/healthz", [](const httplib::Request&, httplib::Response& res) {
            res.set_header("Cache-Control", "no-store");
            res.set_content("ok\n", "text/plain; charset=utf-8");
        });
        server->Get("/api/v1/health", [this](const httplib::Request&, httplib::Response& res) {
            res.set_header("Cache-Control", "no-store");
            std::string body;
            try {
                body = json_provider();
            } catch (const std::exception& ex) {
                logger.log(LogLevel::kError,
                           std::string("health: provider failed: ") + ex.what());
                res.status = 500;
                res.set_content("{\"error\":\"health_unavailable\"}\n",
                                "application/json; charset=utf-8");
                return;
            } catch (...) {
                logger.log(LogLevel::kError, "health: provider failed: unknown exception");
                res.status = 500;
                res.set_content("{\"error\":\"health_unavailable\"}\n",
                                "application/json; charset=utf-8");
                return;
            }
            res.set_content(body + "\n", "application/json; charset=utf-8");
        });

        const std::string host = config.host;
        const int port = static_cast<int>(config.port);
        listen_failed.store(false, std::memory_order_relaxed);
        thread = std::thread([this, host, port]() {
            if (!server->listen(host, port)) {
                listen_failed.store(true, std::memory_order_relaxed);
            }
        });

        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(kListenWaitMs);
        while (std::chrono::steady_clock::now() < deadline) {
            if (server->is_running()) {
                running.store(true, std::memory_order_relaxed);
                logger.log(LogLevel::kInfo,
                           "health: listening on http://" + host + ":" +
                               std::to_string(port) + "/api/v1/health");
                return true;
            }
            if (listen_failed.load(std::memory_order_relaxed)) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }

        server->stop();
        if (thread.joinable()) {
            thread.join();
        }
        server.reset();
        error = "health: cannot listen on " + host + ":" + std::to_string(port);
        return false;
    }

    void stop() {
        std::lock_guard<std::mutex> lock(mutex);
        if (!server) {
            return;
        }
        server->stop();
        if (thread.joinable()) {
            thread.join();
        }
        server.reset();
        running.store(false, std::memory_order_relaxed);
        logger.log(LogLevel::kDebug, "health: stopped");
    }
};

HealthServer::HealthServer(HealthConfig config, std::function<std::string()> json_provider,
                           ILogger& logger)
    : impl_(std::make_unique<Impl>(std::move(config), std::move(json_provider), logger)) {}

HealthServer::~HealthServer() {
    stop();
}

bool HealthServer::start(std::string& error) {
    return impl_->start(error);
}

void HealthServer::stop() {
    impl_->stop();
}

}  // namespace internal
}  // namespace connector
}  // namespace probe
