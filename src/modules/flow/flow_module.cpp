// flow 模块：流级双向副本筛选（FEAT-01）。
//
// 设计依据：
//  - src/core/flow/DESIGN.md（SPK-05：canonical key、生命周期、分片有界关联）；
//  - src/modules/flow/AUDIT.md（错误语义：容量 fail-closed 与内部错误 fail-open 分开）。
//
// 线程模型：v1 只有 capture 线程调用 classify()，流表/拒绝缓存/分片缓存均无锁；
// 计数器通过 IStats 的原子事件上报，API 线程可并发读快照。包路径不做 IO。

#include "probe/flow.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iterator>
#include <list>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "flow_testing.hpp"
#include "probe/filter.hpp"
#include "probe/packet.hpp"
#include "probe/rule.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"

namespace probe {
namespace {

constexpr std::int64_t kSweepIntervalMs = 1000;
constexpr std::int64_t kAuditLogIntervalMs = 30000;
constexpr std::size_t kFlowReserveLimit = 65536;
constexpr std::size_t kDenyCacheReserveLimit = 16384;

std::atomic<flow_testing::Clock> g_clock{nullptr};
std::atomic<unsigned> g_failure_mode{0};

std::int64_t steady_millis() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

std::int64_t monotonic_millis() {
    const flow_testing::Clock clock = g_clock.load(std::memory_order_acquire);
    if (clock != nullptr) {
        return clock();
    }
    return steady_millis();
}

// 同一审计事件最多每 30 秒一条日志，避免异常/容量路径刷屏。
struct LogLimiter {
    bool logged = false;
    std::int64_t last_ms = 0;

    bool allow(std::int64_t now_ms) noexcept {
        if (!logged || now_ms < last_ms || now_ms - last_ms >= kAuditLogIntervalMs) {
            logged = true;
            last_ms = now_ms;
            return true;
        }
        return false;
    }
};

void hash_combine(std::size_t& seed, std::uint64_t value) noexcept {
    seed ^= static_cast<std::size_t>(value + 0x9E3779B97F4A7C15ULL + seed + (seed << 6) +
                                     (seed >> 2));
}

struct Endpoint {
    std::uint32_t ip = 0;
    std::uint16_t port = 0;
};

bool endpoint_less(const Endpoint& left, const Endpoint& right) noexcept {
    if (left.ip != right.ip) {
        return left.ip < right.ip;
    }
    return left.port < right.port;
}

// canonical key 只用于流身份：端点按 (IP, port) 稳定排序，方向不参与规则评估。
struct FlowKey {
    std::uint32_t session = 0;
    bool vlan_present = false;
    std::uint16_t vlan_id = 0;
    std::uint8_t proto = kAnyProto;
    Endpoint a;
    Endpoint b;
};

bool operator==(const FlowKey& left, const FlowKey& right) noexcept {
    return left.session == right.session && left.vlan_present == right.vlan_present &&
           left.vlan_id == right.vlan_id && left.proto == right.proto && left.a.ip == right.a.ip &&
           left.a.port == right.a.port && left.b.ip == right.b.ip && left.b.port == right.b.port;
}

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& key) const noexcept {
        std::size_t seed = 1469598103934665603ULL;
        hash_combine(seed, key.session);
        hash_combine(seed, key.vlan_present ? 1u : 0u);
        hash_combine(seed, key.vlan_id);
        hash_combine(seed, key.proto);
        hash_combine(seed, key.a.ip);
        hash_combine(seed, key.a.port);
        hash_combine(seed, key.b.ip);
        hash_combine(seed, key.b.port);
        return seed;
    }
};

// 分片键按 ADR：session、VLAN、src、dst、proto、ip_id；不含端口（非首片没有端口）。
struct FragmentKey {
    std::uint32_t session = 0;
    bool vlan_present = false;
    std::uint16_t vlan_id = 0;
    std::uint32_t src = 0;
    std::uint32_t dst = 0;
    std::uint8_t proto = kAnyProto;
    std::uint16_t ip_id = 0;
};

bool operator==(const FragmentKey& left, const FragmentKey& right) noexcept {
    return left.session == right.session && left.vlan_present == right.vlan_present &&
           left.vlan_id == right.vlan_id && left.src == right.src && left.dst == right.dst &&
           left.proto == right.proto && left.ip_id == right.ip_id;
}

struct FragmentKeyHash {
    std::size_t operator()(const FragmentKey& key) const noexcept {
        std::size_t seed = 1469598103934665603ULL;
        hash_combine(seed, key.session);
        hash_combine(seed, key.vlan_present ? 1u : 0u);
        hash_combine(seed, key.vlan_id);
        hash_combine(seed, key.src);
        hash_combine(seed, key.dst);
        hash_combine(seed, key.proto);
        hash_combine(seed, key.ip_id);
        return seed;
    }
};

struct FlowEntry {
    std::uint8_t proto = kAnyProto;
    std::int64_t last_seen_ms = 0;
    std::list<FlowKey>::iterator lru_it;
};

struct BufferedFragment {
    std::vector<std::uint8_t> data;
};

struct FragmentPending {
    std::int64_t started_ms = 0;
    std::vector<BufferedFragment> frames;
};

struct FragmentAssociation {
    bool allow = false;
    std::int64_t expires_ms = 0;
};

class FlowClassifier final : public IFlowClassifier {
public:
    FlowClassifier(const FlowConfig& config, ILogger& logger, IStats& stats)
        : config_(config), logger_(logger), stats_(stats) {
        flows_.reserve(std::min(config_.max_flows, kFlowReserveLimit));
        deny_cache_.reserve(std::min(config_.deny_cache_max_entries, kDenyCacheReserveLimit));
        pending_.reserve(64);
        associations_.reserve(256);
    }

    void classify(FrameView frame, const std::shared_ptr<const FilterSnapshot>& snapshot,
                  const FlowCallbacks& callbacks) override {
        bool fragment_path = false;
        const GaugeScope gauge_scope{this};
        try {
            std::int64_t now_ms = 0;
            try {
                now_ms = monotonic_millis();
            } catch (...) {
                now_ms = steady_millis();
            }
            maybe_sweep(now_ms, callbacks);
            update_snapshot(snapshot);

            if (!snapshot) {
                stats_.on_flow_event(FlowEvent::kNoSnapshot);
                try {
                    log_rate_limited(no_snapshot_log_, LogLevel::kError,
                                     "flow: filter snapshot unavailable, dropping frame",
                                     now_ms);
                } catch (...) {
                    // 日志构造失败不得把 no_snapshot 的 fail-closed 决策翻成 fail-open。
                    (void)0;
                }
                emit(frame, false, callbacks);
                return;
            }

            const packet::Fields fields = packet::parse(frame);
            if (fields.kind == packet::L3Kind::kMalformedIpv4) {
                stats_.on_flow_event(FlowEvent::kMalformedFrame);
            }
            const unsigned failure_mode = g_failure_mode.load(std::memory_order_relaxed);
            if (failure_mode == 1) {
                throw std::runtime_error("injected flow failure");
            }

            // 规则表为空：沿用 default_allow_when_empty，逐帧判定、不建流，
            // 避免默认放行的流在热加载后继续存活。
            if (snapshot->rule_count() == 0) {
                emit(frame, snapshot->matches_flow(frame), callbacks);
                return;
            }

            if (fields.kind != packet::L3Kind::kIpv4) {
                // 非 IPv4 / 截断帧：不做流表，沿用快照的全通配语义逐帧判定。
                emit(frame, snapshot->matches_flow(frame), callbacks);
                return;
            }

            if (fields.fragmented()) {
                fragment_path = true;
                if (failure_mode == 2) {
                    throw std::runtime_error("injected flow fragment failure");
                }
                handle_fragment(frame, fields, *snapshot, callbacks, now_ms);
                return;
            }

            if ((fields.proto == kTcpProto || fields.proto == kUdpProto) && fields.has_ports) {
                emit(frame, decide_flow(frame, fields, *snapshot, now_ms), callbacks);
                return;
            }

            // ICMP / 其它协议 / 无端口 TCP-UDP：v1 不做流表，逐包双向判定。
            emit(frame, snapshot->matches_flow(frame), callbacks);
        } catch (const std::exception& error) {
            handle_internal_error(error.what(), frame, callbacks, fragment_path);
        } catch (...) {
            handle_internal_error("unknown exception", frame, callbacks, fragment_path);
        }
    }

private:
    // 析构时把本帧造成的 gauge 变化一次性发布；不抛异常。
    struct GaugeScope {
        FlowClassifier* owner = nullptr;

        ~GaugeScope() {
            if (owner != nullptr && owner->gauges_dirty_) {
                owner->publish_gauges();
            }
        }
    };

    void update_snapshot(const std::shared_ptr<const FilterSnapshot>& snapshot) {
        if (last_snapshot_.get() == snapshot.get()) {
            return;
        }
        // 规则热加载：清空 deny cache，让新规则尽快生效；已允许流不拆。
        deny_cache_.clear();
        last_snapshot_ = snapshot;
        gauges_dirty_ = true;
    }

    void emit(FrameView frame, bool allow, const FlowCallbacks& callbacks) noexcept {
        try {
            if (allow) {
                if (callbacks.forward != nullptr) {
                    callbacks.forward(callbacks.context, frame);
                }
            } else if (callbacks.drop != nullptr) {
                callbacks.drop(callbacks.context, frame);
            }
        } catch (...) {
            // 回调异常由调用方（App）自行审计；这里保证 classify 不把异常带回收包循环。
            (void)0;
        }
    }

    void handle_internal_error(const char* detail, FrameView frame, const FlowCallbacks& callbacks,
                               bool fragment_path) noexcept {
        stats_.on_flow_event(FlowEvent::kInternalError);
        // 未关联分片始终 fail-closed，不受 internal_error_policy 影响。
        const bool fail_open =
            !fragment_path && config_.internal_error_policy == FlowPolicy::kFailOpen;
        std::string message;
        try {
            message = "flow: internal error: ";
            message += detail;
            message += fail_open ? "; fail-open: forwarding frame"
                                 : "; fail-closed: dropping frame";
        } catch (...) {
            // 拼接失败也要继续完成审计与策略动作。
            (void)0;
        }
        std::int64_t now_ms = 0;
        try {
            now_ms = monotonic_millis();
        } catch (...) {
            now_ms = steady_millis();
        }
        log_rate_limited(internal_log_, LogLevel::kError, message, now_ms);
        emit(frame, fail_open, callbacks);
    }

    void log_rate_limited(LogLimiter& limiter, LogLevel level, const std::string& message,
                          std::int64_t now_ms) noexcept {
        if (!limiter.allow(now_ms)) {
            return;
        }
        try {
            logger_.log(level, message);
        } catch (...) {
            (void)0;
        }
    }

    std::int64_t idle_timeout_ms(std::uint8_t proto) const noexcept {
        return static_cast<std::int64_t>(proto == kUdpProto ? config_.udp_idle_timeout_ms
                                                            : config_.tcp_idle_timeout_ms);
    }

    void maybe_sweep(std::int64_t now_ms, const FlowCallbacks& callbacks) {
        if (swept_ && now_ms >= last_sweep_ms_ && now_ms - last_sweep_ms_ < kSweepIntervalMs) {
            return;
        }
        sweep_flows(now_ms);
        sweep_deny_cache(now_ms);
        sweep_fragments(now_ms, callbacks);
        last_sweep_ms_ = now_ms;
        swept_ = true;
    }

    void sweep_flows(std::int64_t now_ms) {
        for (auto it = flows_.begin(); it != flows_.end();) {
            const std::int64_t timeout_ms = idle_timeout_ms(it->second.proto);
            if (now_ms >= it->second.last_seen_ms &&
                now_ms - it->second.last_seen_ms >= timeout_ms) {
                lru_.erase(it->second.lru_it);
                it = flows_.erase(it);
                stats_.on_flow_event(FlowEvent::kTimeout);
                gauges_dirty_ = true;
            } else {
                ++it;
            }
        }
    }

    void sweep_deny_cache(std::int64_t now_ms) {
        for (auto it = deny_cache_.begin(); it != deny_cache_.end();) {
            if (now_ms >= it->second) {
                it = deny_cache_.erase(it);
                gauges_dirty_ = true;
            } else {
                ++it;
            }
        }
    }

    void sweep_fragments(std::int64_t now_ms, const FlowCallbacks& callbacks) {
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (now_ms >= it->second.started_ms &&
                now_ms - it->second.started_ms >=
                    static_cast<std::int64_t>(config_.fragment_window_ms)) {
                stats_.on_flow_event(FlowEvent::kFragmentTimeout);
                for (BufferedFragment& buffered : it->second.frames) {
                    FrameView view;
                    view.data = buffered.data.data();
                    view.size = buffered.data.size();
                    stats_.on_flow_event(FlowEvent::kFragmentDropped);
                    emit(view, false, callbacks);
                    buffered_frames_ -= 1;
                    buffered_bytes_ -= view.size;
                }
                it = pending_.erase(it);
                gauges_dirty_ = true;
            } else {
                ++it;
            }
        }
        for (auto it = associations_.begin(); it != associations_.end();) {
            if (now_ms >= it->second.expires_ms) {
                it = associations_.erase(it);
            } else {
                ++it;
            }
        }
    }

    FlowKey make_flow_key(const packet::Fields& fields, FrameView frame) const noexcept {
        Endpoint first{fields.src, fields.src_port};
        Endpoint second{fields.dst, fields.dst_port};
        if (endpoint_less(second, first)) {
            std::swap(first, second);
        }
        FlowKey key;
        key.session = frame.ifindex != 0 ? frame.ifindex : config_.session_id;
        key.vlan_present = fields.vlan_present;
        key.vlan_id = fields.vlan_id;
        key.proto = fields.proto;
        key.a = first;
        key.b = second;
        return key;
    }

    FragmentKey make_fragment_key(const packet::Fields& fields, FrameView frame) const noexcept {
        FragmentKey key;
        key.session = frame.ifindex != 0 ? frame.ifindex : config_.session_id;
        key.vlan_present = fields.vlan_present;
        key.vlan_id = fields.vlan_id;
        key.src = fields.src;
        key.dst = fields.dst;
        key.proto = fields.proto;
        key.ip_id = fields.ip_id;
        return key;
    }

    bool decide_flow(FrameView frame, const packet::Fields& fields, const FilterSnapshot& snapshot,
                     std::int64_t now_ms) {
        const FlowKey key = make_flow_key(fields, frame);

        const auto denied = deny_cache_.find(key);
        if (denied != deny_cache_.end()) {
            if (now_ms < denied->second) {
                stats_.on_flow_event(FlowEvent::kDenyCacheHit);
                return false;
            }
            deny_cache_.erase(denied);
            gauges_dirty_ = true;
        }

        const auto hit = flows_.find(key);
        if (hit != flows_.end()) {
            hit->second.last_seen_ms = now_ms;
            lru_.splice(lru_.end(), lru_, hit->second.lru_it);
            stats_.on_flow_event(FlowEvent::kHit);
            return true;
        }

        const bool allow = snapshot.matches_flow(frame);
        if (!allow) {
            stats_.on_flow_event(FlowEvent::kDeny);
            remember_denied(key, now_ms);
            return false;
        }

        if (flows_.size() >= config_.max_flows) {
            sweep_flows(now_ms);
            if (flows_.size() >= config_.max_flows) {
                if (config_.capacity_policy == FlowPolicy::kFailClosed) {
                    stats_.on_flow_event(FlowEvent::kCapacityDrop);
                    // 日志字符串构造失败不得改变 fail-closed 决策。
                    try {
                        log_rate_limited(capacity_log_, LogLevel::kWarn,
                                         "flow: capacity exhausted (max_flows=" +
                                             std::to_string(config_.max_flows) +
                                             "), new flow dropped (capacity_policy=fail_closed)",
                                         now_ms);
                    } catch (...) {
                        (void)0;
                    }
                    return false;
                }
                evict_lru_flow();
                try {
                    log_rate_limited(capacity_log_, LogLevel::kWarn,
                                     "flow: capacity exhausted, evicted LRU flow "
                                     "(capacity_policy=fail_open)",
                                     now_ms);
                } catch (...) {
                    (void)0;
                }
            }
        }
        insert_flow(key, fields.proto, now_ms);
        return true;
    }

    void remember_denied(const FlowKey& key, std::int64_t now_ms) {
        if (config_.deny_cache_max_entries == 0) {
            return;
        }
        const std::int64_t expires_ms =
            now_ms + static_cast<std::int64_t>(config_.deny_cache_ttl_ms);
        const auto existing = deny_cache_.find(key);
        if (existing != deny_cache_.end()) {
            existing->second = expires_ms;
            return;
        }
        if (deny_cache_.size() >= config_.deny_cache_max_entries) {
            bool removed_expired = false;
            for (auto it = deny_cache_.begin(); it != deny_cache_.end();) {
                if (now_ms >= it->second) {
                    it = deny_cache_.erase(it);
                    removed_expired = true;
                } else {
                    ++it;
                }
            }
            if (!removed_expired) {
                deny_cache_.erase(deny_cache_.begin());
            }
            stats_.on_flow_event(FlowEvent::kDenyCacheEvict);
            gauges_dirty_ = true;
        }
        deny_cache_.emplace(key, expires_ms);
        gauges_dirty_ = true;
    }

    void insert_flow(const FlowKey& key, std::uint8_t proto, std::int64_t now_ms) {
        lru_.push_back(key);
        const auto list_it = std::prev(lru_.end());
        try {
            const auto inserted = flows_.emplace(key, FlowEntry{});
            if (!inserted.second) {
                lru_.erase(list_it);
                return;
            }
            inserted.first->second.proto = proto;
            inserted.first->second.last_seen_ms = now_ms;
            inserted.first->second.lru_it = list_it;
        } catch (...) {
            lru_.erase(list_it);
            throw;
        }
        stats_.on_flow_event(FlowEvent::kNew);
        gauges_dirty_ = true;
    }

    void evict_lru_flow() {
        while (!lru_.empty()) {
            const FlowKey victim = lru_.front();
            lru_.pop_front();
            const auto it = flows_.find(victim);
            if (it == flows_.end()) {
                continue;
            }
            flows_.erase(it);
            stats_.on_flow_event(FlowEvent::kEvict);
            gauges_dirty_ = true;
            return;
        }
    }

    // 首分片：先按流级规则决策，再记录分片关联，交付首片并释放此前缓存的分片。
    void handle_fragment(FrameView frame, const packet::Fields& fields,
                         const FilterSnapshot& snapshot, const FlowCallbacks& callbacks,
                         std::int64_t now_ms) {
        const FragmentKey fragment_key = make_fragment_key(fields, frame);
        if (fields.fragment_offset_units != 0) {
            const auto association = associations_.find(fragment_key);
            if (association != associations_.end() && now_ms < association->second.expires_ms) {
                emit(frame, association->second.allow, callbacks);
                return;
            }
            if (association != associations_.end()) {
                associations_.erase(association);
            }
            buffer_fragment(frame, fragment_key, now_ms, callbacks);
            return;
        }

        bool allow = false;
        if ((fields.proto == kTcpProto || fields.proto == kUdpProto) && fields.has_ports) {
            allow = decide_flow(frame, fields, snapshot, now_ms);
        } else {
            // 无端口首分片 / 非 TCP-UDP：不做流表，逐包双向判定后关联后续分片。
            allow = snapshot.matches_flow(frame);
        }
        store_association(fragment_key, allow, now_ms);
        emit(frame, allow, callbacks);
        release_pending_fragments(fragment_key, allow, callbacks);
    }

    void buffer_fragment(FrameView frame, const FragmentKey& key, std::int64_t now_ms,
                         const FlowCallbacks& callbacks) {
        const bool too_many = buffered_frames_ >= config_.fragment_max_entries;
        const bool too_large =
            frame.size > config_.fragment_max_bytes ||
            buffered_bytes_ > config_.fragment_max_bytes - frame.size;
        if (too_many || too_large) {
            stats_.on_flow_event(FlowEvent::kFragmentOverflow);
            try {
                log_rate_limited(fragment_log_, LogLevel::kWarn,
                                 "flow: fragment buffer exhausted (entries=" +
                                     std::to_string(config_.fragment_max_entries) + ", bytes=" +
                                     std::to_string(config_.fragment_max_bytes) +
                                     "), dropping fragment",
                                 now_ms);
            } catch (...) {
                (void)0;
            }
            emit(frame, false, callbacks);
            return;
        }
        FragmentPending& pending = pending_[key];
        if (pending.frames.empty()) {
            pending.started_ms = now_ms;
        }
        BufferedFragment buffered;
        buffered.data.assign(frame.data, frame.data + frame.size);
        pending.frames.push_back(std::move(buffered));
        buffered_frames_ += 1;
        buffered_bytes_ += frame.size;
        stats_.on_flow_event(FlowEvent::kFragmentBuffered);
        gauges_dirty_ = true;
    }

    void release_pending_fragments(const FragmentKey& key, bool allow,
                                   const FlowCallbacks& callbacks) {
        const auto pending = pending_.find(key);
        if (pending == pending_.end()) {
            return;
        }
        for (BufferedFragment& buffered : pending->second.frames) {
            FrameView view;
            view.data = buffered.data.data();
            view.size = buffered.data.size();
            stats_.on_flow_event(allow ? FlowEvent::kFragmentReleased
                                       : FlowEvent::kFragmentDropped);
            emit(view, allow, callbacks);
            buffered_frames_ -= 1;
            buffered_bytes_ -= view.size;
        }
        pending_.erase(pending);
        gauges_dirty_ = true;
    }

    void store_association(const FragmentKey& key, bool allow, std::int64_t now_ms) {
        const FragmentAssociation association{
            allow, now_ms + static_cast<std::int64_t>(config_.fragment_window_ms)};
        const auto existing = associations_.find(key);
        if (existing != associations_.end()) {
            existing->second = association;
            return;
        }
        if (associations_.size() >= config_.fragment_max_entries) {
            for (auto it = associations_.begin(); it != associations_.end();) {
                if (now_ms >= it->second.expires_ms) {
                    it = associations_.erase(it);
                } else {
                    ++it;
                }
            }
            if (associations_.size() >= config_.fragment_max_entries) {
                associations_.erase(associations_.begin());
            }
        }
        associations_.emplace(key, association);
    }

    void publish_gauges() noexcept {
        FlowGauges gauges;
        gauges.active_flows = flows_.size();
        gauges.deny_cache_entries = deny_cache_.size();
        gauges.buffered_fragments = buffered_frames_;
        gauges.buffered_fragment_bytes = buffered_bytes_;
        stats_.on_flow_gauges(gauges);
        gauges_dirty_ = false;
    }

    FlowConfig config_;
    ILogger& logger_;
    IStats& stats_;

    std::shared_ptr<const FilterSnapshot> last_snapshot_;
    std::unordered_map<FlowKey, FlowEntry, FlowKeyHash> flows_;
    std::list<FlowKey> lru_;
    std::unordered_map<FlowKey, std::int64_t, FlowKeyHash> deny_cache_;
    std::unordered_map<FragmentKey, FragmentPending, FragmentKeyHash> pending_;
    std::unordered_map<FragmentKey, FragmentAssociation, FragmentKeyHash> associations_;
    std::size_t buffered_frames_ = 0;
    std::size_t buffered_bytes_ = 0;
    bool gauges_dirty_ = false;
    bool swept_ = false;
    std::int64_t last_sweep_ms_ = 0;
    LogLimiter capacity_log_;
    LogLimiter internal_log_;
    LogLimiter no_snapshot_log_;
    LogLimiter fragment_log_;
};

bool valid_config(const FlowConfig& config, std::string& error) {
    if (config.max_flows == 0) {
        error = "flow.max_flows must be greater than 0";
        return false;
    }
    if (config.tcp_idle_timeout_ms == 0 || config.udp_idle_timeout_ms == 0) {
        error = "flow idle timeouts must be greater than 0";
        return false;
    }
    if (config.deny_cache_ttl_ms == 0 || config.deny_cache_max_entries == 0) {
        error = "flow deny cache settings must be greater than 0";
        return false;
    }
    if (config.fragment_window_ms == 0 || config.fragment_max_entries == 0 ||
        config.fragment_max_bytes == 0) {
        error = "flow fragment buffer settings must be greater than 0";
        return false;
    }
    return true;
}

}  // namespace

std::unique_ptr<IFlowClassifier> create_flow_classifier(const FlowConfig& config, ILogger& logger,
                                                        IStats& stats, std::string& error) {
    if (!valid_config(config, error)) {
        return nullptr;
    }
    try {
        return std::make_unique<FlowClassifier>(config, logger, stats);
    } catch (const std::exception& ex) {
        error = std::string("cannot create flow classifier: ") + ex.what();
        return nullptr;
    }
}

namespace flow_testing {

void set_monotonic_clock(Clock clock) noexcept {
    g_clock.store(clock, std::memory_order_release);
}

void set_failure_injection(unsigned mode) noexcept {
    g_failure_mode.store(mode, std::memory_order_relaxed);
}

}  // namespace flow_testing

}  // namespace probe
