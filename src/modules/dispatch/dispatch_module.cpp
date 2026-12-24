// dispatch 模块：zeek veth 的 ensure/检测、发送与计数。
// 契约 probe/dispatch.hpp；行为见 docs/interfaces/02-module-contracts.md 第 4 节与需求基线 §8/§9。
//
// 线程模型：health 线程（ensure + 状态判定 + MTU 恢复）、worker 线程（出队按路发送）、
// capture 线程调用 submit()。check_once() 可在任意线程调用，与 health 线程用 check_mutex_ 串行化。

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "clock_hook.hpp"

#include "probe/dispatch.hpp"
#include "probe/network.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"

namespace probe {
namespace {

// ETH_P_ALL（host byte order）：发送 socket 绑定到具体接口后按接口发送。
constexpr std::uint16_t kEtherTypeAll = 0x0003;
constexpr std::chrono::seconds kMtuResampleInterval{5};

// EMSGSIZE 窗口口径（需求基线 §9.2，实机 172.16.196.44 暴露）：
// 连续计数在"成功与失败交错"时永不触发，所以除快速路径外还要看比例与突发。
//  - 滑动窗口 1000 次"确定性发送结果"（kOk / kPayloadTooLarge）里 EMSGSIZE 占比 ≥ 1%；
//  - 或 10 秒内累计 EMSGSIZE ≥ 100 次；
//  - 至少积累 100 个样本才判定，避免启动瞬间 1 次失败就误报。
constexpr std::size_t kMtuWindowSize = 1000;
constexpr std::size_t kMtuWindowMinSamples = 100;
constexpr std::uint32_t kMtuWindowPermille = 10;   // 10‰ = 1%
constexpr std::uint32_t kMtuWindowMinErrors = 3;   // 至少 3 次失败才算"有比例问题"

// kSendFailing 进入日志的限频窗口：状态可能每轮健康检查都成立，但日志不能刷屏。
// 只有日志被限频，状态与 detail 照常每轮更新（需求基线 §9.2"不许静默"）。
constexpr std::int64_t kSendFailingLogIntervalMs = 30000;

// 通用的"同 key 至少 N 秒一次"限流器。
struct LogLimiter {
    std::int64_t last_ms = 0;
    bool logged = false;

    bool allow(std::int64_t now_ms, std::int64_t min_interval_ms) noexcept {
        if (logged && now_ms - last_ms < min_interval_ms) {
            return false;
        }
        logged = true;
        last_ms = now_ms;
        return true;
    }
};   // 10‰ = 1%
constexpr std::uint32_t kMtuBurstErrors = 100;
constexpr std::size_t kMtuBurstBuckets = 10;       // 10 个 1 秒桶 = 10 秒

// 实机（172.16.196.44）确认：GRO 聚合出大帧后转投小 MTU veth 是首要诱因。
// owner 裁定（item 262 / 需求基线 §8.5）：offload 由程序启动时自行关闭并复读校验，
// 所以提示必须是"程序已关过 offload，仍有 EMSGSIZE 就是别的原因"，不再让运维手工关。
constexpr const char* kMtuMismatchHint =
    "the program disables GRO/LRO/TSO/GSO on the capture iface at startup, so persistent "
    "EMSGSIZE points elsewhere (peer veth MTU, jumbo frames, or driver)";

std::int64_t steady_millis() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

std::mutex g_clock_mutex;
std::function<std::int64_t()> g_clock_override;

std::int64_t monotonic_now_millis() {
    std::lock_guard<std::mutex> guard(g_clock_mutex);
    if (g_clock_override) {
        return g_clock_override();
    }
    return steady_millis();
}

struct MtuWindow {
    std::array<std::uint8_t, kMtuWindowSize> samples{};
    std::size_t head = 0;
    std::size_t filled = 0;
    std::uint32_t errors = 0;
    std::array<std::uint32_t, kMtuBurstBuckets> buckets{};
    std::size_t bucket_head = 0;
    std::int64_t bucket_stamp = 0;
    bool bucket_started = false;
    bool ratio_alert = false;
    bool burst_alert = false;

    // 按秒桶推进到 now_ms：超过 10 秒的桶整体失效（读取侧也要调用，避免静默后仍报旧的 10 秒告警）。
    void advance_buckets(std::int64_t now_ms) noexcept {
        if (!bucket_started) {
            bucket_started = true;
            bucket_stamp = now_ms;
            buckets.fill(0);
            return;
        }
        const std::int64_t elapsed_seconds = (now_ms - bucket_stamp) / 1000;
        if (elapsed_seconds <= 0) {
            return;
        }
        const std::size_t steps = static_cast<std::size_t>(
            elapsed_seconds < static_cast<std::int64_t>(kMtuBurstBuckets)
                ? elapsed_seconds
                : static_cast<std::int64_t>(kMtuBurstBuckets));
        for (std::size_t index = 0; index < steps; ++index) {
            bucket_head = (bucket_head + 1) % kMtuBurstBuckets;
            buckets[bucket_head] = 0;
        }
        bucket_stamp += static_cast<std::int64_t>(steps) * 1000;
        if (elapsed_seconds >= static_cast<std::int64_t>(kMtuBurstBuckets)) {
            bucket_stamp = now_ms;
        }
    }

    std::uint32_t burst_total() const noexcept {
        std::uint32_t total = 0;
        for (const std::uint32_t count : buckets) {
            total += count;
        }
        return total;
    }

    void update_flags() noexcept {
        // 三条同时满足才判比例：样本足够多、失败次数不是"偶发单帧"、占比达标。
        ratio_alert = filled >= kMtuWindowMinSamples && errors >= kMtuWindowMinErrors &&
                      static_cast<std::size_t>(errors) * 1000u >=
                          filled * kMtuWindowPermille;
        burst_alert = burst_total() >= kMtuBurstErrors;
    }

    void record(bool is_error, std::int64_t now_ms) noexcept {
        if (filled == kMtuWindowSize) {
            errors -= samples[head];
        } else {
            ++filled;
        }
        const std::uint8_t value = is_error ? 1u : 0u;
        samples[head] = value;
        errors += value;
        head = (head + 1) % kMtuWindowSize;

        advance_buckets(now_ms);
        if (is_error) {
            ++buckets[bucket_head];
        }
        update_flags();
    }

    // 读取侧刷新：只推进时间、不产生样本，让过期的 10 秒窗口失效。
    void refresh(std::int64_t now_ms) noexcept {
        advance_buckets(now_ms);
        update_flags();
    }

    void reset() noexcept {
        samples.fill(0);
        head = 0;
        filled = 0;
        errors = 0;
        buckets.fill(0);
        bucket_head = 0;
        bucket_stamp = 0;
        bucket_started = false;
        ratio_alert = false;
        burst_alert = false;
    }
};

// 供 detail 文案使用的只读快照。
struct MtuWindowFacts {
    std::size_t samples = 0;
    std::size_t errors = 0;
    std::uint32_t burst = 0;
    bool alert = false;
};

std::int64_t epoch_millis() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

struct EngineSlot {
    std::string local;
    std::string peer;

    // 状态与结构化字段（由 status_mutex 保护）。
    mutable std::mutex status_mutex;
    EngineStatus status;
    bool created_by_program = false;
    bool peer_up_seen = false;
    bool local_existed = false;
    bool local_configured = false;
    bool peer_configured = false;   // netns 模式：对端 MTU/up 已配置成功
    std::string netns_target;       // 本次建链使用的 netns 目标（空 = 宿主 netns）
    std::uint32_t effective_mtu = 0;
    VethOpStatus veth_status = VethOpStatus::kOk;  // 最近一次 ensure 动作结果
    bool peer_mtu_warned = false;                  // 对端 MTU 提示的限频标记
    std::string pending_detail;

    // 发送 socket 只在 health 线程打开、worker 线程使用。
    std::mutex socket_mutex;
    std::unique_ptr<IPacketSocket> socket;
    std::uint32_t bound_ifindex = 0;
    std::string socket_error;

    // kSendFailing 进入日志的三条分支各有独立限流器（由 send_log_mutex 保护）。
    mutable std::mutex send_log_mutex;
    std::array<LogLimiter, 3> send_failing_logs{};

    // EMSGSIZE 窗口（worker 线程写，health 线程读；由 mtu_window_mutex 保护）。
    mutable std::mutex mtu_window_mutex;
    MtuWindow mtu_window;

    // 连续错误计数与累计计数（worker 线程写，health 线程读）。
    std::atomic<int> consecutive_send_errors{0};
    std::atomic<int> consecutive_mtu_errors{0};
    // kSendFailing 恢复只尝试一次之后才报告可用，保证该态至少暴露一个健康检查周期。
    std::atomic<bool> send_recovery_attempted{false};
    std::atomic<bool> available{false};

    std::chrono::steady_clock::time_point last_mtu_resample{};
};

class Dispatch final : public IDispatch {
public:
    Dispatch(DispatchConfig config, INetworkSystem& network, IStats& stats, ILogger& logger)
        : config_(std::move(config)), network_(network), stats_(stats), logger_(logger) {
        for (std::size_t index = 0; index < kEngineCount; ++index) {
            EngineSlot& slot = slots_[index];
            slot.local = config_.endpoints[index].veth;
            slot.peer = config_.endpoints[index].peer;
            slot.status.engine = static_cast<Engine>(index);
            slot.status.local_veth = slot.local;
            slot.status.peer_veth = slot.peer;
            slot.status.state = EngineState::kLocalMissing;
        }
    }

    ~Dispatch() override {
        stop();
    }

    OpResult start() override {
        std::lock_guard<std::mutex> guard(lifecycle_mutex_);
        if (running_) {
            return OpResult::success();  // 幂等
        }
        stopped_.store(false);
        worker_stop_.store(false);
        health_stop_.store(false);
        // 启动时立即执行一轮 ensure + 状态判定（契约 §4.1/§4.2）。
        check_once_locked();
        try {
            worker_thread_ = std::thread(&Dispatch::worker_loop, this);
            health_thread_ = std::thread(&Dispatch::health_loop, this);
        } catch (const std::exception& error) {
            {
                std::lock_guard<std::mutex> queue_guard(queue_mutex_);
                worker_stop_.store(true);
            }
            {
                std::lock_guard<std::mutex> health_guard(health_mutex_);
                health_stop_.store(true);
            }
            queue_cv_.notify_all();
            health_cv_.notify_all();
            if (worker_thread_.joinable()) {
                worker_thread_.join();
            }
            if (health_thread_.joinable()) {
                health_thread_.join();
            }
            return OpResult::failure(OpStatus::kInternal,
                                     std::string("cannot start dispatch threads: ") + error.what());
        }
        running_ = true;
        return OpResult::success();
    }

    void stop() override {
        {
            std::lock_guard<std::mutex> guard(lifecycle_mutex_);
            if (!running_) {
                return;  // 幂等
            }
            running_ = false;
            stopped_.store(true);
        }
        // 置标志必须在持锁状态下完成，再在锁外通知：
        // 否则可能出现"等待方刚检查完谓词、尚未进入等待"时通知丢失，
        // 工作线程就会永久停在条件变量上，join() 随之永久阻塞（item 305 的挂死形态）。
        {
            std::lock_guard<std::mutex> guard(queue_mutex_);
            worker_stop_.store(true);
        }
        queue_cv_.notify_all();
        if (worker_thread_.joinable()) {
            worker_thread_.join();
        }
        {
            std::lock_guard<std::mutex> guard(health_mutex_);
            health_stop_.store(true);
        }
        health_cv_.notify_all();
        if (health_thread_.joinable()) {
            health_thread_.join();
        }
        std::lock_guard<std::mutex> guard(check_mutex_);
        for (EngineSlot& slot : slots_) {
            std::lock_guard<std::mutex> socket_guard(slot.socket_mutex);
            slot.socket.reset();
            slot.available.store(false);
        }
        any_available_.store(false);
    }

    void submit(FrameView frame) override {
        if (frame_empty(frame)) {
            return;  // 空帧不是真实流量，不计数
        }
        const std::size_t bytes = frame.size;
        if (stopped_.load()) {
            // 停机后仍被调用：不再入队，按队列丢弃计数（不冒充"唯一引擎全断"）。
            stats_.on_queue_drop(bytes);
            return;
        }
        if (!any_available_.load()) {
            stats_.on_all_down_drop(bytes);
            return;
        }
        {
            std::lock_guard<std::mutex> guard(queue_mutex_);
            if (queue_.size() >= config_.queue_capacity) {
                stats_.on_queue_drop(bytes);
                return;
            }
            queue_.emplace_back(frame.data, frame.data + bytes);
        }
        stats_.on_accepted(bytes);
        queue_cv_.notify_one();
    }

    EngineStatus status(Engine engine) const override {
        const std::size_t index = engine_index(engine);
        if (index >= kEngineCount) {
            return EngineStatus{};
        }
        const EngineSlot& slot = slots_[index];
        std::lock_guard<std::mutex> guard(slot.status_mutex);
        EngineStatus copy = slot.status;
        copy.mtu_errors = static_cast<std::uint64_t>(slot.consecutive_mtu_errors.load());
        return copy;
    }

    void check_once() override {
        check_once_locked();
    }

    bool any_available() const noexcept override {
        return any_available_.load();
    }

private:
    void check_once_locked() {
        std::lock_guard<std::mutex> guard(check_mutex_);
        bool any = false;
        for (std::size_t index = 0; index < kEngineCount; ++index) {
            evaluate(index);
            any = any || slots_[index].available.load();
        }
        any_available_.store(any);
    }

    // 判定 §9.2 各步。返回 true 表示本轮执行了恢复动作，调用方需重读链路并重判。
    bool compute_state(EngineSlot& slot, const InterfaceLink& link, EngineState& state,
                       std::string& detail) {
        // 每轮从干净状态开始：本函数会被调用两次（恢复后重判），不能沿用上一轮的结论。
        state = EngineState::kAvailable;
        detail.clear();
        if (!link.exists) {
            state = EngineState::kLocalMissing;
            detail = slot.pending_detail.empty() ? "local veth does not exist"
                                                 : slot.pending_detail;
        } else {
            // netns 模式下对端在容器 netns 内，宿主 netns 解析不到 peer 名属于正常现象，
            // 不能按 §9.2 第 2 步判 kPeerMissing；链路状态以 carrier 为准。
            const bool peer_in_netns = !slot.netns_target.empty();
            bool peer_missing = false;
            if (!peer_in_netns) {
                const bool peer_name_mismatch =
                    link.peer_resolved && link.peer_name != slot.peer;
                const bool peer_unresolved_and_down = !link.peer_resolved && !link.carrier;
                if (peer_name_mismatch || peer_unresolved_and_down) {
                    // §9.2 第 2 步：名字不符，或 peer 不可解析（且非本程序管理的跨 netns）。
                    state = EngineState::kPeerMissing;
                    detail = peer_name_mismatch
                                 ? "iflink points to " + link.peer_name +
                                       ", configured peer is " + slot.peer
                                 : "peer is not resolvable in this netns and carrier is down";
                    peer_missing = true;
                }
            }
            if (!peer_missing) {
                if (!link.admin_up) {
                    state = EngineState::kPeerDown;
                    detail = "local interface is administratively down";
                } else if (link.carrier) {
                    std::lock_guard<std::mutex> guard(slot.status_mutex);
                    slot.peer_up_seen = true;
                } else if (slot.created_by_program && !slot.peer_up_seen) {
                    // §9.3 第 1 种：本次建链、对端从未 up —— 是"在等"，不是"断过"。
                    state = EngineState::kPeerWaitUp;
                    detail = peer_in_netns
                                 ? "local veth created by program, waiting for peer in "
                                   "container netns"
                                 : "local veth created by program, waiting for peer";
                } else {
                    // §9.3 第 2/3 种：状态仍是 kPeerDown，但文案必须能区分"曾经通、现在断"与
                    // "本进程没建过这条链路、无法判断对端是否曾起来过"（重启后最常见的误读）。
                    state = EngineState::kPeerDown;
                    if (slot.peer_up_seen) {
                        detail = "carrier is down after the link had been up in this process";
                    } else if (peer_in_netns) {
                        detail =
                            "carrier is down; peer is in the container netns and has not been "
                            "observed up in this process";
                    } else {
                        detail =
                            "carrier is down; this veth was not created by this process, so it is "
                            "unknown whether the peer was ever up";
                    }
                }
            }
        }

    if (state == EngineState::kAvailable) {
        const std::uint32_t ifindex = network_.interface_index(slot.local);
        bool socket_ready = false;
        {
            std::lock_guard<std::mutex> guard(slot.socket_mutex);
            if (slot.socket && slot.bound_ifindex == ifindex && ifindex != 0) {
                socket_ready = true;
            } else {
                // 本端被删除后重建导致 ifindex 变化：旧 socket 绑的是失效 ifindex。
                slot.socket.reset();
                slot.bound_ifindex = 0;
            }
        }
        if (!socket_ready && ifindex != 0) {
            open_socket(slot);
            std::lock_guard<std::mutex> guard(slot.socket_mutex);
            socket_ready = slot.socket != nullptr;
        }
        const int threshold = std::max(1, static_cast<int>(config_.send_error_degrade_threshold));
        // A44：契约 §9.2 第 4 步的顺序是"先连续 EMSGSIZE 阈值 → 再 socket / 其它发送失败"。
        const MtuWindowFacts mtu_facts = read_mtu_window(slot);
        if (slot.consecutive_mtu_errors.load() >= threshold) {
            // 快速路径：连续失败达到阈值。
            state = EngineState::kMtuMismatch;
            detail = "consecutive EMSGSIZE reached threshold; " + mtu_window_detail(mtu_facts) +
                     " (" + std::to_string(slot.consecutive_mtu_errors.load()) +
                     " consecutive)";
            if (recover_mtu(slot)) {
                return true;  // 调用方重读链路并从第 1 步重判（A50）
            }
        } else if (mtu_facts.alert) {
            // 窗口路径（§9.2）：成功与失败交错时连续计数永远清不到阈值，
            // 这里靠"近 1000 次占比 ≥1%"或"10 秒内 ≥100 次"暴露。
            state = EngineState::kMtuMismatch;
            detail = mtu_window_detail(mtu_facts);
            if (recover_mtu(slot)) {
                return true;
            }
        } else if (!socket_ready) {
            state = EngineState::kSendFailing;
            detail = "cannot open send socket: " + slot.socket_error;
            log_send_failing(slot, 0, "cannot open send socket (" + slot.socket_error + ")");
        } else if (slot.consecutive_send_errors.load() >= threshold) {
            // 恢复路径（产品负责 A48 裁定）：进入 kSendFailing 后 available=false，
            // worker 不再发送，连续计数就永远清不了，只能靠本端消失兜底。
            // 因此：第一轮先如实报 kSendFailing（让运维看得见），下一轮重开 socket
            // 并清零连续计数，再按 §9.2 第 4 步重新判定。
            if (!slot.send_recovery_attempted.load()) {
                slot.send_recovery_attempted.store(true);
                state = EngineState::kSendFailing;
                detail = "consecutive send failures reached threshold; will retry send socket "
                         "on next health check";
                log_send_failing(slot, 1,
                                 "consecutive send failures reached threshold; will retry send "
                                 "socket on next health check");
            } else if (recover_send_side(slot)) {
                slot.send_recovery_attempted.store(false);
                logger_.log(LogLevel::kInfo,
                            "dispatch: send side recovered on " + slot.local +
                                " (socket reopened, consecutive error counter cleared)");
                return true;  // 恢复后同样从第 1 步重判
            } else {
                state = EngineState::kSendFailing;
                detail = "consecutive send failures reached threshold; socket reopen failed: " +
                         slot.socket_error;
                log_send_failing(slot, 2,
                                 "send socket reopen failed (" + slot.socket_error + ")");
            }
        }
    }
        return false;
    }

    void evaluate(std::size_t index) {
        EngineSlot& slot = slots_[index];
        InterfaceLink link = network_.query_link(slot.local);
        if (!link.exists) {
            if (slot.local_existed) {
                // 本端消失（被外部删除）：peer_up_seen / created_by_program 复位，
                // 旧发送 socket 失效必须关闭（ifindex 可能被系统复用）。
                reset_slot_state_after_disappearance(slot);
            }
            slot.local_existed = false;
            ensure_local(slot);
            link = network_.query_link(slot.local);
        } else if (slot.created_by_program && !slot.local_configured) {
            // 上次建链成功但本端配置未完成：先补本端。
            configure_local(slot);
            link = network_.query_link(slot.local);
        } else if (slot.created_by_program && !slot.peer_configured) {
            // netns 模式：本端已就绪但对端 MTU/up 未完成，逐轮重试。
            configure_peer(slot);
            link = network_.query_link(slot.local);
        }
        if (link.exists) {
            slot.local_existed = true;
        }

        EngineState state = EngineState::kAvailable;
        std::string detail;

        // A50：恢复（MTU 恢复 / 发送侧恢复）成功后必须从判定第 1 步重判，
        // 不能直接假定可用——重判要用恢复后的链路事实。
        if (compute_state(slot, link, state, detail)) {
            link = network_.query_link(slot.local);
            if (!compute_state(slot, link, state, detail)) {
                // 第二次不再恢复（限频），沿用本轮结果。
            }
        }

        // 复用链路以本端实际 MTU 为生效值（契约 §4.1 第 1 条），提示与发布都用这个值。
        if (!slot.created_by_program && link.exists) {
            std::lock_guard<std::mutex> guard(slot.status_mutex);
            slot.effective_mtu = link.mtu;
        }

        // 对端 MTU 只读提示：本端 EMSGSIZE 反映不了对端 MTU，超标帧在对端接收路径被丢，
        // 程序测不出来，只能提示部署要求（产品负责批准：只进 detail 与日志，不加 API 字段）。
        if (link.exists && link.peer_resolved) {
            const std::uint32_t peer_mtu = network_.interface_mtu(slot.peer);
            if (peer_mtu != 0 && slot.effective_mtu != 0 && peer_mtu < slot.effective_mtu) {
                const std::string hint =
                    "peer " + slot.peer + " MTU " + std::to_string(peer_mtu) +
                    " is smaller than local MTU " + std::to_string(slot.effective_mtu) +
                    "; oversized frames are dropped by the peer (deployment requirement: peer MTU >= veth_mtu)";
                detail = detail.empty() ? hint : detail + "; " + hint;
                if (!slot.peer_mtu_warned) {
                    slot.peer_mtu_warned = true;
                    logger_.log(LogLevel::kError, "dispatch: " + slot.local + ": " + hint);
                }
            } else {
                slot.peer_mtu_warned = false;
            }
        }

        {
            std::lock_guard<std::mutex> guard(slot.status_mutex);
            slot.status.state = state;
            slot.status.detail = detail;
            slot.status.checked_at_ms = epoch_millis();
            slot.status.created_by_program = slot.created_by_program;
            slot.status.peer_up_seen = slot.peer_up_seen;
            slot.status.peer_in_netns = !slot.netns_target.empty();
            // 复用链路（非本程序创建）以本端实际 MTU 为生效值（契约 §4.1 第 1 条）。
            if (!slot.created_by_program) {
                slot.effective_mtu = link.mtu;
            }
            slot.status.effective_mtu = slot.effective_mtu;
            // 契约 v1.2：EngineStatus.mtu_errors 是"连续 EMSGSIZE 计数"（stats 侧才是累计）。
            slot.status.mtu_errors = static_cast<std::uint64_t>(slot.consecutive_mtu_errors.load());
            slot.status.veth_status = slot.veth_status;
        }
        slot.available.store(state == EngineState::kAvailable);
    }

    // 本端消失后的复位（契约 §9.1：peer_up_seen 保持到本端消失/重建）。
    void reset_slot_state_after_disappearance(EngineSlot& slot) {
        {
            std::lock_guard<std::mutex> guard(slot.socket_mutex);
            slot.socket.reset();
            slot.bound_ifindex = 0;
        }
        reset_mtu_window(slot);
        std::lock_guard<std::mutex> guard(slot.status_mutex);
        slot.peer_up_seen = false;
        slot.created_by_program = false;
        slot.local_configured = false;
        slot.peer_configured = false;
        slot.netns_target.clear();
        slot.effective_mtu = 0;
        slot.consecutive_send_errors.store(0);
        slot.consecutive_mtu_errors.store(0);
        slot.send_recovery_attempted.store(false);
        slot.last_mtu_resample = std::chrono::steady_clock::time_point{};
        logger_.log(LogLevel::kInfo, "dispatch: local veth " + slot.local +
                                         " disappeared; state and send socket reset");
    }

    void record_mtu_sample(EngineSlot& slot, bool is_error) {
        std::lock_guard<std::mutex> guard(slot.mtu_window_mutex);
        slot.mtu_window.record(is_error, monotonic_now_millis());
    }

    MtuWindowFacts read_mtu_window(EngineSlot& slot) const {
        std::lock_guard<std::mutex> guard(slot.mtu_window_mutex);
        // 按读取时刻淘汰过期桶：静默一段时间后不能再保留"last 10s"告警。
        slot.mtu_window.refresh(monotonic_now_millis());
        MtuWindowFacts facts;
        facts.samples = slot.mtu_window.filled;
        facts.errors = slot.mtu_window.errors;
        std::uint32_t burst_total = 0;
        for (const std::uint32_t count : slot.mtu_window.buckets) {
            burst_total += count;
        }
        facts.burst = burst_total;
        facts.alert = slot.mtu_window.ratio_alert || slot.mtu_window.burst_alert;
        return facts;
    }

    void reset_mtu_window(EngineSlot& slot) {
        std::lock_guard<std::mutex> guard(slot.mtu_window_mutex);
        slot.mtu_window.reset();
    }

    static std::string mtu_window_detail(const MtuWindowFacts& facts) {
        const std::size_t permille =
            facts.samples == 0 ? 0 : (facts.errors * 1000) / facts.samples;
        std::string text = "EMSGSIZE " + std::to_string(permille / 10) + "." +
                           std::to_string(permille % 10) + "% in last " +
                           std::to_string(facts.samples) + " sends (" +
                           std::to_string(facts.errors) + "/" +
                           std::to_string(facts.samples) + "), " +
                           std::to_string(facts.burst) + " in last 10s; " +
                           kMtuMismatchHint;
        return text;
    }

    // 进入 kSendFailing 时的 error 级日志（按分支限频；状态与 detail 不受影响）。
    void log_send_failing(EngineSlot& slot, std::size_t branch, const std::string& reason) {
        {
            std::lock_guard<std::mutex> guard(slot.send_log_mutex);
            if (!slot.send_failing_logs[branch].allow(monotonic_now_millis(),
                                                      kSendFailingLogIntervalMs)) {
                return;
            }
        }
        logger_.log(LogLevel::kError,
                    "dispatch: engine " + std::string(engine_name(slot.status.engine)) +
                        " (veth " + slot.local + ") entered send_failing: " + reason +
                        "; consecutive_send_errors=" +
                        std::to_string(slot.consecutive_send_errors.load()));
    }

    void set_veth_status(EngineSlot& slot, VethOpStatus status) {
        std::lock_guard<std::mutex> guard(slot.status_mutex);
        slot.veth_status = status;
    }

    void ensure_local(EngineSlot& slot) {
        slot.pending_detail.clear();
        if (!config_.create_veth) {
            slot.pending_detail = "create_veth disabled and local veth is missing";
            return;
        }

        // 每次 ensure 重新解析 netns 目标：容器重启换 PID 后，pidfile 更新即可自愈。
        std::string netns_target;
        if (config_.netns_target_provider) {
            std::string provider_error;
            if (!config_.netns_target_provider(netns_target, provider_error) ||
                netns_target.empty()) {
                slot.pending_detail = "netns target unavailable";
                if (!provider_error.empty()) {
                    slot.pending_detail += ": " + provider_error;
                }
                set_veth_status(slot, VethOpStatus::kNetnsUnavailable);
                return;
            }
        }

        // netns 模式下对端在容器 netns 内，宿主侧看不到，名字冲突交给 ip 命令判定。
        if (netns_target.empty() && network_.interface_index(slot.peer) != 0) {
            slot.pending_detail = "peer name " + slot.peer + " is taken by another device";
            set_veth_status(slot, VethOpStatus::kNameConflict);
            return;
        }

        const VethOpResult created =
            network_.create_veth_pair(slot.local, slot.peer, netns_target);
        if (!created.ok()) {
            slot.pending_detail = std::string("create veth pair failed (") +
                                  veth_op_status_name(created.status) + "): " + created.message;
            set_veth_status(slot, created.status);
            logger_.log(LogLevel::kWarn, "dispatch: " + slot.pending_detail);
            return;
        }
        set_veth_status(slot, VethOpStatus::kOk);
        logger_.log(LogLevel::kInfo,
                    "dispatch: created veth pair " + slot.local + " <-> " + slot.peer +
                        (netns_target.empty() ? std::string()
                                              : " (peer in netns " + netns_target + ")"));
        {
            std::lock_guard<std::mutex> guard(slot.status_mutex);
            slot.created_by_program = true;
            slot.local_configured = false;
            slot.peer_configured = netns_target.empty();
            slot.netns_target = netns_target;
        }
        configure_local(slot);
        if (!netns_target.empty()) {
            configure_peer(slot);
        }
    }

    // v1.4.0：未配置 netns 时只配置本端（引擎侧负责对端）；
    // 配置了 netns 时本端、对端都由程序配置，两端 MTU 相同。
    void configure_local(EngineSlot& slot) {
        const std::uint32_t mtu = config_.resolved_veth_mtu;
        if (mtu != 0 && !apply_mtu(slot, slot.local, mtu, "")) {
            return;
        }
        if (!apply_up(slot, slot.local, "")) {
            return;
        }
        std::lock_guard<std::mutex> guard(slot.status_mutex);
        slot.local_configured = true;
        if (mtu != 0) {
            slot.effective_mtu = mtu;
        }
    }

    // netns 模式：在容器 netns 内配置对端 MTU 与 up，失败下一轮健康检查重试。
    void configure_peer(EngineSlot& slot) {
        const std::string netns = slot.netns_target;
        if (netns.empty()) {
            std::lock_guard<std::mutex> guard(slot.status_mutex);
            slot.peer_configured = true;
            return;
        }
        const std::uint32_t mtu = config_.resolved_veth_mtu;
        if (mtu != 0 && !apply_mtu(slot, slot.peer, mtu, netns)) {
            return;
        }
        if (!apply_up(slot, slot.peer, netns)) {
            return;
        }
        {
            std::lock_guard<std::mutex> guard(slot.status_mutex);
            slot.peer_configured = true;
        }
        logger_.log(LogLevel::kInfo,
                    "dispatch: configured peer " + slot.peer + " in netns " + netns +
                        (mtu != 0 ? " (mtu " + std::to_string(mtu) + ", up)" : " (up)"));
    }

    bool apply_mtu(EngineSlot& slot, const std::string& ifname, std::uint32_t mtu,
                   const std::string& netns) {
        const VethOpResult result = network_.set_mtu(ifname, mtu, netns);
        if (!result.ok()) {
            set_veth_status(slot, result.status);
            logger_.log(LogLevel::kWarn, "dispatch: set mtu " + std::to_string(mtu) + " on " +
                                             ifname +
                                             (netns.empty() ? std::string()
                                                            : " in netns " + netns) +
                                             " failed (" + veth_op_status_name(result.status) +
                                             "): " + result.message);
            return false;
        }
        set_veth_status(slot, VethOpStatus::kOk);
        return true;
    }

    bool apply_up(EngineSlot& slot, const std::string& ifname, const std::string& netns) {
        const VethOpResult result = network_.set_up(ifname, netns);
        if (!result.ok()) {
            set_veth_status(slot, result.status);
            logger_.log(LogLevel::kWarn, "dispatch: set up " + ifname +
                                             (netns.empty() ? std::string()
                                                            : " in netns " + netns) +
                                             " failed (" + veth_op_status_name(result.status) +
                                             "): " + result.message);
            return false;
        }
        set_veth_status(slot, VethOpStatus::kOk);
        return true;
    }

    // kSendFailing 的恢复：重开本端 send socket 并清零连续失败计数。
    // 返回 true 表示 socket 已就绪，可由调用方回到可用态（下一帧发送失败会重新累计）。
    bool recover_send_side(EngineSlot& slot) {
        {
            std::lock_guard<std::mutex> guard(slot.socket_mutex);
            slot.socket.reset();
            slot.bound_ifindex = 0;
        }
        slot.consecutive_send_errors.store(0);
        open_socket(slot);
        std::lock_guard<std::mutex> guard(slot.socket_mutex);
        return slot.socket != nullptr;
    }

    void open_socket(EngineSlot& slot) {
        std::string error;
        std::unique_ptr<IPacketSocket> socket = network_.open_packet_socket(error);
        if (!socket) {
            slot.socket_error = error.empty() ? "open_packet_socket failed" : error;
            return;
        }
        const std::uint32_t ifindex = network_.interface_index(slot.local);
        if (ifindex == 0) {
            slot.socket_error = "cannot resolve ifindex of " + slot.local;
            return;
        }
        const OpResult bound = socket->bind(ifindex, kEtherTypeAll, false);
        if (!bound.ok()) {
            slot.socket_error = bound.message;
            return;
        }
        {
            std::lock_guard<std::mutex> guard(slot.socket_mutex);
            slot.socket = std::move(socket);
            slot.bound_ifindex = ifindex;
            slot.socket_error.clear();
        }
    }

    // 契约 §4.4：仅 kMtuMismatch + 继承模式 + 本程序建链时，限频重采样并只升本端。
    bool recover_mtu(EngineSlot& slot) {
        if (config_.veth_mtu != 0 || !config_.inherit_mtu_provider) {
            return false;
        }
        {
            std::lock_guard<std::mutex> guard(slot.status_mutex);
            if (!slot.created_by_program) {
                return false;
            }
        }
        const auto now = std::chrono::steady_clock::now();
        if (slot.last_mtu_resample != std::chrono::steady_clock::time_point{} &&
            now - slot.last_mtu_resample < kMtuResampleInterval) {
            return false;
        }
        slot.last_mtu_resample = now;
        const std::uint32_t candidate = config_.inherit_mtu_provider();
        if (candidate == 0) {
            return false;
        }
        std::uint32_t current = 0;
        {
            std::lock_guard<std::mutex> guard(slot.status_mutex);
            current = slot.effective_mtu;
        }
        if (candidate <= current) {
            return false;
        }
        // netns 模式：先升对端再升本端，避免出现本端已升、对端仍小的丢包窗口。
        // 未配置 netns 时仍只升本端（对端 MTU 归引擎侧），失败则保持 kMtuMismatch。
        if (!slot.netns_target.empty() &&
            !apply_mtu(slot, slot.peer, candidate, slot.netns_target)) {
            logger_.log(LogLevel::kWarn, "dispatch: mtu recovery on peer " + slot.peer +
                                             " in netns " + slot.netns_target + " failed");
            return false;
        }
        if (!apply_mtu(slot, slot.local, candidate, "")) {
            logger_.log(LogLevel::kWarn, "dispatch: mtu recovery on " + slot.local + " failed");
            return false;
        }
        std::lock_guard<std::mutex> guard(slot.status_mutex);
        slot.effective_mtu = candidate;
        slot.consecutive_mtu_errors.store(0);
        // 恢复后清空窗口：让新 MTU 重新积累样本，避免用旧样本立刻再判一次。
        reset_mtu_window(slot);
        logger_.log(LogLevel::kInfo, "dispatch: mtu recovered on " + slot.local + " to " +
                                         std::to_string(candidate));
        return true;
    }

    void health_loop() {
        const int interval_ms = std::max(1, static_cast<int>(config_.health_interval_ms));
        // 分片等待：即使通知丢失（谓词已检查、未进入等待），最多滞留 slice 毫秒就重查一次，
        // 不会出现"要等满整个 health_interval_ms（默认 1s、测试里可到 1 小时）才能退出"。
        const int slice_ms = std::min(interval_ms, 100);
        int waited_ms = 0;
        while (true) {
            std::unique_lock<std::mutex> lock(health_mutex_);
            const bool stopping = health_cv_.wait_for(
                lock, std::chrono::milliseconds(slice_ms), [this] { return health_stop_.load(); });
            lock.unlock();
            if (stopping) {
                return;
            }
            waited_ms += slice_ms;
            if (waited_ms < interval_ms) {
                continue;
            }
            waited_ms = 0;
            check_once_locked();
        }
    }

    void worker_loop() {
        while (true) {
            std::vector<std::uint8_t> frame;
            {
                std::unique_lock<std::mutex> lock(queue_mutex_);
                // 有上限的等待（100ms）：即使 stop() 的通知与 wait 竞争丢失，
                // 工作线程也会自己醒来看一眼 worker_stop_，不会永久挂住导致 join() 卡死。
                const bool woke = queue_cv_.wait_for(
                    lock, std::chrono::milliseconds(100),
                    [this] { return !queue_.empty() || worker_stop_.load(); });
                if (!woke) {
                    continue;  // 超时且无帧：回去重新检查（含 worker_stop_）
                }
                if (queue_.empty()) {
                    if (worker_stop_.load()) {
                        return;
                    }
                    continue;
                }
                frame = std::move(queue_.front());
                queue_.pop_front();
            }
            for (std::size_t index = 0; index < kEngineCount; ++index) {
                send_to_engine(index, frame);
            }
        }
    }

    void send_to_engine(std::size_t index, const std::vector<std::uint8_t>& frame) {
        EngineSlot& slot = slots_[index];
        const Engine engine = static_cast<Engine>(index);
        if (!slot.available.load()) {
            stats_.on_unavailable_drop(engine, frame.size());
            return;
        }
        SendOutcome outcome;
        {
            std::lock_guard<std::mutex> guard(slot.socket_mutex);
            if (!slot.socket) {
                stats_.on_unavailable_drop(engine, frame.size());
                return;
            }
            outcome = slot.socket->send(frame.data(), frame.size());
        }
        switch (outcome.status) {
            case SendStatus::kOk:
                stats_.on_sent(engine, frame.size());
                slot.consecutive_send_errors.store(0);
                slot.consecutive_mtu_errors.store(0);
                slot.send_recovery_attempted.store(false);
                record_mtu_sample(slot, false);
                break;
            case SendStatus::kWouldBlock:
                // 该路本帧丢弃，不降级（契约 §4.3）。
                stats_.on_send_error(engine, frame.size());
                break;
            case SendStatus::kPayloadTooLarge:
                // EMSGSIZE 单列，不计入 send_errors（需求基线 §8.3.4）。
                stats_.on_mtu_error(engine, frame.size());
                slot.consecutive_mtu_errors.fetch_add(1);
                record_mtu_sample(slot, true);
                break;
            case SendStatus::kLinkError:
                stats_.on_send_error(engine, frame.size());
                slot.consecutive_send_errors.fetch_add(1);
                break;
        }
    }

    DispatchConfig config_;
    INetworkSystem& network_;
    IStats& stats_;
    ILogger& logger_;

    std::array<EngineSlot, kEngineCount> slots_{};
    std::atomic<bool> any_available_{false};

    std::mutex lifecycle_mutex_;
    std::mutex check_mutex_;
    bool running_ = false;
    std::atomic<bool> stopped_{false};

    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::deque<std::vector<std::uint8_t>> queue_;
    std::atomic<bool> worker_stop_{false};
    std::thread worker_thread_;

    std::mutex health_mutex_;
    std::condition_variable health_cv_;
    std::atomic<bool> health_stop_{false};
    std::thread health_thread_;
};

}  // namespace

std::unique_ptr<IDispatch> create_dispatch(const DispatchConfig& config, INetworkSystem& network,
                                           IStats& stats, ILogger& logger, std::string& error) {
    if (config.queue_capacity == 0) {
        error = "dispatch: queue_capacity must be greater than 0";
        return nullptr;
    }
    return std::make_unique<Dispatch>(config, network, stats, logger);
}

namespace dispatch_testing {

void set_monotonic_clock(std::function<std::int64_t()> clock) {
    std::lock_guard<std::mutex> guard(g_clock_mutex);
    g_clock_override = std::move(clock);
}

std::int64_t monotonic_millis() {
    return monotonic_now_millis();
}

}  // namespace dispatch_testing

}  // namespace probe
