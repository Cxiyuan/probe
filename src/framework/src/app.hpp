#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "logger.hpp"
#include "probe/api.hpp"
#include "probe/business.hpp"
#include "probe/capture.hpp"
#include "probe/config.hpp"
#include "probe/dispatch.hpp"
#include "probe/filter.hpp"
#include "probe/flow.hpp"
#include "probe/network.hpp"
#include "probe/spool.hpp"
#include "probe/stats.hpp"
#include "probe/store.hpp"
#include "rule_service.hpp"

namespace probe {

// 进程主框架：按固定顺序初始化模块、启动收包线程、等待 SIGINT/SIGTERM、
// 逆序优雅退出。线程模型见 docs/architecture/01-design.md。
// FEAT-06b：实现 IBusinessActions，由 BusinessController 在 fresh C/A 时驱动
// capture/spool 的停止与恢复。
class App final : private IBusinessActions {
public:
    explicit App(AppConfig config);
    ~App();

    App(const App&) = delete;
    App& operator=(const App&) = delete;

    // 阻塞运行直到收到信号或内部请求退出。返回进程退出码。
    int run();

private:
    bool initialize(std::string& error);
    void start_capture_thread();
    void capture_loop();
    void handle_frame(FrameView frame);
    static void flow_forward_callback(void* context, FrameView frame);
    static void flow_drop_callback(void* context, FrameView frame);
    void log_dispatch_error(const char* detail) noexcept;
    void shutdown();
    void log_summary();

    // IBusinessActions：只在业务控制器线程（或启动路径）调用。
    OpResult stop_business(std::string& error) override;
    OpResult start_business(std::string& error) override;
    void stop_capture_locked();
    void start_business_monitor();
    void signal_business_monitor_stop();
    void stop_business_monitor();

    AppConfig config_;
    Logger logger_;

    std::unique_ptr<IStats> stats_;
    std::unique_ptr<IStore> store_;
    std::unique_ptr<IFilter> filter_;
    std::unique_ptr<IFlowClassifier> flow_;
    std::unique_ptr<RuleService> rule_service_;
    std::unique_ptr<INetworkSystem> network_;
    std::unique_ptr<IDispatch> dispatch_;
    std::unique_ptr<ISpool> spool_;
    std::unique_ptr<IApiServer> api_;
    std::unique_ptr<ICapture> capture_;
    std::unique_ptr<BusinessController> business_controller_;

    std::thread capture_thread_;
    std::atomic<bool> stopping_{false};
    // 业务停止（Kafka C）主动停 capture 时为 true，避免 capture_loop 把它当成
    // “意外退出”再发 SIGTERM。进程停机由 stopping_ 覆盖。
    std::atomic<bool> capture_stop_expected_{false};
    std::atomic<std::uint64_t> dispatch_error_count_{0};
    std::atomic<std::uint64_t> frame_error_count_{0};
    bool capture_opened_ = false;
    bool shutdown_done_ = false;

    // capture/spool 生命周期由业务动作与停机路径串行化。
    std::mutex business_action_mutex_;
    std::mutex business_monitor_mutex_;
    std::condition_variable business_monitor_cv_;
    std::thread business_monitor_thread_;
    std::atomic<bool> business_monitor_stop_{false};
};

}  // namespace probe
