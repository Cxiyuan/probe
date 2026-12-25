#include "app.hpp"

#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <ctime>
#include <exception>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>

#include <signal.h>
#include <time.h>
#include <unistd.h>

#include "shutdown_summary.hpp"
#include "veth_mtu.hpp"

namespace probe {
namespace {

constexpr long kShutdownPollNs = 200L * 1000L * 1000L;

std::string trim_whitespace(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = text.find_last_not_of(" \t\r\n");
    return text.substr(first, last - first + 1);
}

bool is_positive_pid(const std::string& text) {
    if (text.empty()) {
        return false;
    }
    std::uint64_t pid = 0;
    const char* begin = text.data();
    const char* end = begin + text.size();
    const auto result = std::from_chars(begin, end, pid);
    return result.ec == std::errc() && result.ptr == end && pid > 0 &&
           pid <= static_cast<std::uint64_t>(std::numeric_limits<int>::max());
}

// 每次 ensure 重新读取 pidfile，容器重启换 PID 后自动指向新 netns。
bool read_netns_target(const std::string& literal, const std::string& pidfile,
                       std::string& target, std::string& error) {
    if (!literal.empty()) {
        target = literal;
        return true;
    }
    std::ifstream input(pidfile);
    if (!input) {
        error = "cannot read netns pidfile: " + pidfile;
        return false;
    }
    std::string text;
    std::getline(input, text);
    text = trim_whitespace(text);
    if (text.empty()) {
        error = "netns pidfile is empty: " + pidfile;
        return false;
    }
    if (!is_positive_pid(text)) {
        error = "netns pidfile must contain a positive PID: " + pidfile;
        return false;
    }
    target = text;
    return true;
}

}  // namespace

App::App(AppConfig config) : config_(std::move(config)), logger_(config_.log_level) {}

App::~App() {
    shutdown();
}

bool App::initialize(std::string& error) {
    logger_.log(LogLevel::kInfo,
                std::string("probe starting (contract=") + kContractVersion + ")");

    stats_ = create_stats(logger_, error);
    if (!stats_) {
        return false;
    }
    OpResult result = stats_->start_sampling();
    if (!result.ok()) {
        error = "stats sampling start failed: " + result.message;
        return false;
    }

    store_ = create_store(config_.store, logger_, error);
    if (!store_) {
        return false;
    }
    result = store_->open();
    if (!result.ok()) {
        error = "store open failed: " + result.message;
        return false;
    }

    filter_ = create_filter(config_.filter, logger_, error);
    if (!filter_) {
        return false;
    }

    flow_ = create_flow_classifier(config_.flow, logger_, *stats_, error);
    if (!flow_) {
        error = "flow classifier init failed: " + error;
        return false;
    }

    rule_service_ =
        std::make_unique<RuleService>(*store_, *filter_, logger_, config_.filter.max_rules);
    result = rule_service_->load_initial();
    if (!result.ok()) {
        error = "initial rule load failed: " + result.message;
        return false;
    }

    network_ = create_network_system(config_.platform.sysfs_root, logger_, error);
    if (!network_) {
        error = "network system init failed: " + error;
        return false;
    }

    config_.capture.exclude_interfaces.clear();
    for (std::size_t i = 0; i < kEngineCount; ++i) {
        const auto& endpoint = config_.dispatch.endpoints[i];
        config_.capture.exclude_interfaces.push_back(endpoint.veth);
        config_.capture.exclude_interfaces.push_back(endpoint.peer);
    }

    VethMtuResolution mtu_resolution;
    result = resolve_veth_mtu(config_.capture, *network_, config_.dispatch.veth_mtu,
                              mtu_resolution);
    if (!result.ok()) {
        error = "veth mtu resolution failed: " + result.message;
        return false;
    }
    config_.dispatch.resolved_veth_mtu = mtu_resolution.veth_mtu;
    if (mtu_resolution.inherit) {
        const CaptureConfig capture_copy = config_.capture;
        INetworkSystem* const network_ptr = network_.get();
        config_.dispatch.inherit_mtu_provider =
            [capture_copy, network_ptr]() -> std::uint32_t {
            std::string ignored;
            return resolve_capture_mtu(capture_copy, *network_ptr, ignored);
        };
    } else {
        config_.dispatch.inherit_mtu_provider = nullptr;
    }
    logger_.log(LogLevel::kInfo,
                "mtu: capture=" + std::to_string(mtu_resolution.capture_mtu) + " veth=" +
                    std::to_string(mtu_resolution.veth_mtu) +
                    (mtu_resolution.inherit ? " (inherit)" : " (explicit)"));

    // 单引擎（zeek）：配置了 netns 时，由 dispatch 把对端建入容器 netns 并配置 MTU/up。
    const auto& zeek_endpoint =
        config_.dispatch.endpoints[engine_index(Engine::kZeek)];
    if (!zeek_endpoint.netns.empty() || !zeek_endpoint.netns_pidfile.empty()) {
        const std::string literal = zeek_endpoint.netns;
        const std::string pidfile = zeek_endpoint.netns_pidfile;
        config_.dispatch.netns_target_provider =
            [literal, pidfile](std::string& target, std::string& provider_error) {
                return read_netns_target(literal, pidfile, target, provider_error);
            };
        logger_.log(LogLevel::kInfo,
                    "dispatch: zeek peer " + zeek_endpoint.peer +
                        " will be created in container netns (" +
                        (literal.empty() ? "pidfile " + pidfile : "target " + literal) +
                        "); peer MTU/up managed by program");
    }

    dispatch_ = create_dispatch(config_.dispatch, *network_, *stats_, logger_, error);
    if (!dispatch_) {
        return false;
    }
    result = dispatch_->start();
    if (!result.ok()) {
        error = "dispatch start failed: " + result.message;
        return false;
    }
    for (std::size_t i = 0; i < kEngineCount; ++i) {
        const auto engine = static_cast<Engine>(i);
        const EngineStatus status = dispatch_->status(engine);
        logger_.log(LogLevel::kInfo,
                    std::string("engine ") + engine_name(engine) + " veth=" + status.local_veth +
                        " peer=" + status.peer_veth + " state=" + engine_state_name(status.state) +
                        (status.detail.empty() ? "" : " detail=" + status.detail));
    }

    std::string effective_config;
    if (!config_to_json(config_, effective_config, error)) {
        error = "effective config serialization failed: " + error;
        return false;
    }
    config_.api.effective_config_json = std::move(effective_config);
    // 运行期字段：仅用于 /api/v1/health 的 modules.capture.interface。
    config_.api.capture_interface = config_.capture.interface_name;
    logger_.log(LogLevel::kInfo,
                config_.api.token.empty() ? "api: bearer token authentication disabled"
                                          : "api: bearer token authentication enabled");

    // 有界 pcap spool：只保存 flow 筛选后的副本，与 capture 线程解耦。
    // 目录/权限问题只降级 spool，绝不阻止 capture 启动。spool 的启动动作由
    // 业务控制器驱动（fresh C 时以 stopped 启动，不产生任何 spool 写入）。
    spool_ = create_spool(config_.spool, logger_, *stats_, error);
    if (!spool_) {
        error = "spool init failed: " + error;
        return false;
    }

    // FEAT-06b：启动时先读一次 connector 状态。
    // fresh C -> 以 stopped 启动（不建 capture、不启 spool；API/health/admin 正常）；
    // A/unknown/unavailable/stale/未部署/control 关闭 -> 正常启动。
    // 私有继承的基类转换必须发生在成员函数上下文；显式转换后再交给
    // make_unique（std::make_unique 内部无法访问 App 的私有基类）。
    business_controller_ = std::make_unique<BusinessController>(
        config_.api.connector_state, BusinessControlOptions{}, *stats_, logger_,
        static_cast<IBusinessActions&>(*this));
    try {
        business_controller_->initialize();
    } catch (const std::exception& ex) {
        error = std::string("business init failed: ") + ex.what();
        return false;
    } catch (...) {
        error = "business init failed: unknown exception";
        return false;
    }
    const BusinessStatus business = business_controller_->status();
    if (business.state == BusinessState::kStarting) {
        // 启动路径上的 open/start 失败仍是致命错误（保持既有行为）；运行期恢复
        // 失败只进入 starting 并按 retry_interval 重试，不会走到这里。
        error = "business start failed: " +
                (business.last_error.empty() ? std::string("unknown error")
                                             : business.last_error);
        return false;
    }
    if (business.state == BusinessState::kStopped) {
        logger_.log(LogLevel::kInfo,
                    "business: started with capture/spool stopped (reason=" +
                        (business.reason.empty() ? std::string("unknown") : business.reason) +
                        ")");
    }

    api_ = create_api_server(config_.api, logger_, *rule_service_, *dispatch_, *stats_, error);
    if (!api_) {
        return false;
    }
    result = api_->start();
    if (!result.ok()) {
        error = "api start failed: " + result.message;
        return false;
    }
    start_business_monitor();
    logger_.log(LogLevel::kInfo, "api listening on http://" + config_.api.host + ":" +
                                     std::to_string(config_.api.port));
    return true;
}

void App::start_capture_thread() {
    capture_thread_ = std::thread([this]() { capture_loop(); });
}

void App::capture_loop() {
    try {
        capture_->run([this](FrameView frame) { handle_frame(frame); });
    } catch (const std::exception& ex) {
        logger_.log(LogLevel::kError, std::string("capture loop threw: ") + ex.what());
    } catch (...) {
        logger_.log(LogLevel::kError, "capture loop threw an unknown exception");
    }

    // 业务停止（connector fresh C）主动停 capture 不算意外；只有真正的收包故障
    // 才请求整个进程退出。
    if (!stopping_.load(std::memory_order_relaxed) &&
        !capture_stop_expected_.load(std::memory_order_relaxed)) {
        logger_.log(LogLevel::kError, "capture loop exited unexpectedly; requesting shutdown");
        kill(getpid(), SIGTERM);
    }
}

void App::handle_frame(FrameView frame) {
    if (frame_empty(frame)) {
        return;
    }
    stats_->on_captured(frame.size);
    const FlowCallbacks callbacks{this, &App::flow_forward_callback, &App::flow_drop_callback};
    try {
        const std::shared_ptr<const FilterSnapshot> snapshot = filter_->current();
        flow_->classify(frame, snapshot, callbacks);
        return;
    } catch (const std::exception& ex) {
        // 流分类器按契约自行处理内部错误；走到这里说明不变量已破坏。
        stats_->on_flow_event(FlowEvent::kInternalError);
        const std::uint64_t count = frame_error_count_.fetch_add(1) + 1;
        if (count == 1 || count % 1000 == 0) {
            try {
                logger_.log(LogLevel::kError,
                            std::string("frame handling fallback: ") + ex.what());
            } catch (...) {
                (void)0;
            }
        }
    } catch (...) {
        stats_->on_flow_event(FlowEvent::kInternalError);
        const std::uint64_t count = frame_error_count_.fetch_add(1) + 1;
        if (count == 1 || count % 1000 == 0) {
            try {
                logger_.log(LogLevel::kError,
                            "frame handling fallback: unknown exception");
            } catch (...) {
                (void)0;
            }
        }
    }
    // 兜底策略与流分类器一致：内部错误默认 fail-open，可配置 fail-closed。
    if (config_.flow.internal_error_policy == FlowPolicy::kFailOpen) {
        flow_forward_callback(this, frame);
    } else {
        flow_drop_callback(this, frame);
    }
}

void App::flow_forward_callback(void* context, FrameView frame) {
    if (context == nullptr) {
        return;
    }
    auto* app = static_cast<App*>(context);
    app->stats_->on_matched(frame.size);
    // spool 只是旁路副本：入队失败/降级由 spool 自行计数，不影响 dispatch/flow 决策。
    if (app->spool_) {
        app->spool_->submit(frame);
    }
    try {
        app->dispatch_->submit(frame);
    } catch (const std::exception& ex) {
        app->stats_->on_flow_event(FlowEvent::kDispatchError);
        app->log_dispatch_error(ex.what());
    } catch (...) {
        app->stats_->on_flow_event(FlowEvent::kDispatchError);
        app->log_dispatch_error("unknown exception");
    }
}

void App::flow_drop_callback(void* context, FrameView frame) {
    if (context == nullptr) {
        return;
    }
    static_cast<App*>(context)->stats_->on_filtered_out(frame.size);
}

void App::log_dispatch_error(const char* detail) noexcept {
    const std::uint64_t count = dispatch_error_count_.fetch_add(1) + 1;
    if (count != 1 && count % 1000 != 0) {
        return;
    }
    try {
        logger_.log(LogLevel::kError, std::string("dispatch submit error: ") + detail);
    } catch (...) {
        (void)0;
    }
}

OpResult App::stop_business(std::string& error) {
    (void)error;
    // 与 start_business/shutdown 串行化：控制器保证动作不重入，这里再兜一层，
    // 避免停机路径与监控线程同时操作 capture/dispatch/spool。
    std::lock_guard<std::mutex> guard(business_action_mutex_);
    stop_capture_locked();
    if (dispatch_) {
        // quiesce：停止接收新帧、排空已入队帧并 join 工作线程；返回后不会再向
        // Zeek 发出任何已排队帧（业务 stopped 的语义）。
        dispatch_->stop();
    }
    if (spool_) {
        // 停止时 worker 会 finalize 当前段，之后的帧不再写盘；spool 重试/淘汰
        // 语义不变。
        spool_->stop();
    }
    return OpResult::success();
}

OpResult App::start_business(std::string& error) {
    if (stopping_.load(std::memory_order_relaxed)) {
        error = "probe is stopping";
        return OpResult::failure(OpStatus::kInternal, error);
    }
    // spool.start() 会扫描 spool/handoff 全目录做恢复对账。放在业务动作锁之外：
    // 监控线程的长扫描不阻塞停机路径；spool 自身串行化 start/stop，且 stop()
    // 会请求取消正在进行的扫描（见 spool_module.cpp）。
    if (spool_) {
        const OpResult spool_result = spool_->start();
        if (!spool_result.ok()) {
            // 与启动路径一致：spool 失败只降级 modules.spool/健康，不阻断 capture。
            logger_.log(LogLevel::kError,
                        "spool start failed, capture continues: " + spool_result.message);
        } else if (config_.spool.enabled) {
            logger_.log(LogLevel::kInfo, "spool: enabled at " + config_.spool.path);
        } else {
            logger_.log(LogLevel::kInfo, "spool: disabled by configuration");
        }
    }

    std::lock_guard<std::mutex> guard(business_action_mutex_);
    if (stopping_.load(std::memory_order_relaxed)) {
        // spool.start() 在锁外完成，这里可能恰逢 shutdown 已走过 spool.stop()；
        // 再收尾一次，避免恢复动作在停机过程中留下运行中的 worker。
        if (spool_) {
            spool_->stop();
        }
        error = "probe is stopping";
        return OpResult::failure(OpStatus::kInternal, error);
    }
    if (capture_ || capture_opened_ || capture_thread_.joinable()) {
        // 不应发生：残留 capture 实例/已打开标记/线程说明上一次动作没有走完停止
        // 路径。不得把它当作“已恢复成功”；先按停止路径 quiesce/close/join，再重建。
        logger_.log(LogLevel::kWarn,
                    "business: stale capture found before restart; stopping it first");
        stop_capture_locked();
    }
    if (dispatch_) {
        // C 态停业务时 dispatch 已 quiesce；恢复时重新打开发送 socket/线程。
        const OpResult dispatch_result = dispatch_->start();
        if (!dispatch_result.ok()) {
            error = "dispatch start failed: " + dispatch_result.message;
            return OpResult::failure(OpStatus::kInternal, error);
        }
    }
    // Capture::stop() 会置位内部 stop_requested_，open() 不会清除，因此恢复时
    // 必须新建实例而不是复用旧对象。
    capture_ = create_capture(config_.capture, *network_, logger_, error);
    if (!capture_) {
        if (error.empty()) {
            error = "capture init failed";
        }
        return OpResult::failure(OpStatus::kInternal, error);
    }
    capture_stop_expected_.store(false, std::memory_order_relaxed);
    const OpResult opened = capture_->open();
    if (!opened.ok()) {
        capture_.reset();
        error = "capture open failed: " + opened.message;
        return OpResult::failure(opened.status == OpStatus::kOk ? OpStatus::kInternal
                                                               : opened.status,
                                 error);
    }
    capture_opened_ = true;
    try {
        start_capture_thread();
    } catch (const std::exception& ex) {
        capture_->close();
        capture_.reset();
        capture_opened_ = false;
        error = std::string("capture thread start failed: ") + ex.what();
        return OpResult::failure(OpStatus::kInternal, error);
    } catch (...) {
        capture_->close();
        capture_.reset();
        capture_opened_ = false;
        error = "capture thread start failed: unknown exception";
        return OpResult::failure(OpStatus::kInternal, error);
    }
    logger_.log(LogLevel::kInfo, "capture started on interface=" + config_.capture.interface_name);
    return OpResult::success();
}

void App::stop_capture_locked() {
    if (capture_) {
        // 先标记为“预期停止”，避免 capture_loop 把业务停止当成收包故障。
        capture_stop_expected_.store(true, std::memory_order_relaxed);
        capture_->stop();
    }
    if (capture_thread_.joinable()) {
        capture_thread_.join();
    }
    if (capture_ && capture_opened_) {
        capture_->close();
    }
    if (capture_) {
        capture_.reset();
        logger_.log(LogLevel::kInfo, "capture stopped");
    }
    capture_opened_ = false;
}

void App::start_business_monitor() {
    if (!business_controller_ || !business_controller_->control_enabled()) {
        return;
    }
    business_monitor_stop_.store(false, std::memory_order_relaxed);
    const auto interval = std::chrono::milliseconds(business_controller_->poll_interval_ms());
    try {
        business_monitor_thread_ = std::thread([this, interval]() {
            std::unique_lock<std::mutex> lock(business_monitor_mutex_);
            while (!business_monitor_stop_.load(std::memory_order_relaxed)) {
                business_monitor_cv_.wait_for(lock, interval, [this]() {
                    return business_monitor_stop_.load(std::memory_order_relaxed);
                });
                if (business_monitor_stop_.load(std::memory_order_relaxed)) {
                    break;
                }
                lock.unlock();
                try {
                    business_controller_->poll();
                } catch (const std::exception& ex) {
                    try {
                        logger_.log(LogLevel::kError,
                                    std::string("business poll failed: ") + ex.what());
                    } catch (...) {
                        (void)0;
                    }
                } catch (...) {
                    try {
                        logger_.log(LogLevel::kError,
                                    "business poll failed: unknown exception");
                    } catch (...) {
                        (void)0;
                    }
                }
                lock.lock();
            }
        });
    } catch (const std::exception& ex) {
        logger_.log(LogLevel::kError,
                    std::string("business: cannot start monitor thread: ") + ex.what());
    } catch (...) {
        logger_.log(LogLevel::kError, "business: cannot start monitor thread: unknown exception");
    }
}

void App::signal_business_monitor_stop() {
    business_monitor_stop_.store(true, std::memory_order_relaxed);
    business_monitor_cv_.notify_all();
}

void App::stop_business_monitor() {
    signal_business_monitor_stop();
    if (business_monitor_thread_.joinable()) {
        business_monitor_thread_.join();
    }
}

int App::run() {
    std::string error;
    if (!initialize(error)) {
        logger_.log(LogLevel::kError, "startup failed: " + error);
        shutdown();
        return 1;
    }

    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);

    bool stop_requested = false;
    while (!stop_requested) {
        struct timespec timeout {};
        timeout.tv_sec = 0;
        timeout.tv_nsec = kShutdownPollNs;
        const int received = sigtimedwait(&signals, nullptr, &timeout);
        if (received == SIGINT || received == SIGTERM) {
            logger_.log(LogLevel::kInfo,
                        std::string("received ") + (received == SIGINT ? "SIGINT" : "SIGTERM") +
                            ", shutting down");
            stop_requested = true;
        } else if (received < 0 && errno != EAGAIN && errno != EINTR) {
            logger_.log(LogLevel::kWarn, "sigtimedwait failed, shutting down");
            stop_requested = true;
        }
    }

    shutdown();
    return 0;
}

void App::shutdown() {
    if (shutdown_done_) {
        return;
    }
    shutdown_done_ = true;
    stopping_.store(true, std::memory_order_relaxed);

    // 先只发停止信号、暂不 join 监控线程：监控线程可能正卡在业务动作里
    // （例如 spool 目录扫描）。先停 capture/dispatch/spool（spool.stop() 会
    // 取消进行中的扫描），监控线程看到 stopping_ 后退出，再 join，避免 SIGTERM
    // 被长扫描拖住。
    signal_business_monitor_stop();
    {
        std::lock_guard<std::mutex> guard(business_action_mutex_);
        stop_capture_locked();
        if (dispatch_) {
            dispatch_->stop();
        }
        if (spool_) {
            spool_->stop();
        }
    }
    stop_business_monitor();
    if (api_) {
        api_->stop();
    }
    if (stats_) {
        stats_->stop_sampling();
    }
    if (store_) {
        store_->close();
    }

    log_summary();
    logger_.log(LogLevel::kInfo, "probe stopped");
}

void App::log_summary() {
    if (!stats_) {
        return;
    }
    logger_.log(LogLevel::kInfo, format_shutdown_summary(stats_->snapshot()));
}

}  // namespace probe
