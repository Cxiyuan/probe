// flow 模块单元测试（FEAT-01）。
//
// 覆盖：canonical 双向流、反向首包、deny cache、热加载、超时/容量、内部错误
// 与容量策略分离、ICMP/非 IPv4/畸形、VLAN、IPv4 分片有界关联。
// 所有构建/测试走 GitHub Actions，本地不编译。

#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "probe/filter.hpp"
#include "probe/flow.hpp"
#include "probe/rule.hpp"
#include "probe/stats.hpp"
#include "probe/types.hpp"
#include "probe/wire.hpp"

#include "../../../src/modules/flow/flow_testing.hpp"

namespace {

int g_failures = 0;

void report_failure(const char* file, int line, const std::string& message) {
    std::printf("FAIL %s:%d: %s\n", file, line, message.c_str());
    ++g_failures;
}

#define CHECK_TRUE(expr)                                                       \
    do {                                                                       \
        if (!(expr)) {                                                         \
            report_failure(__FILE__, __LINE__, "expected true: " #expr);       \
        }                                                                      \
    } while (false)

#define CHECK_FALSE(expr)                                                      \
    do {                                                                       \
        if ((expr)) {                                                          \
            report_failure(__FILE__, __LINE__, "expected false: " #expr);      \
        }                                                                      \
    } while (false)

#define CHECK_EQ(actual, expected)                                             \
    do {                                                                       \
        const auto actual_value = (actual);                                    \
        const auto expected_value = (expected);                                \
        if (!(actual_value == expected_value)) {                               \
            report_failure(__FILE__, __LINE__,                                 \
                           std::string("expected ") + #actual + " == " + #expected); \
        }                                                                      \
    } while (false)

class NullLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string&) override {}
};

std::int64_t g_now_ms = 1000;

std::int64_t fake_clock() {
    return g_now_ms;
}

void append_be16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

void append_be32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 24));
    out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFF));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
    out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

void append_mac(std::vector<std::uint8_t>& out) {
    for (int index = 0; index < 6; ++index) {
        out.push_back(0x02);
    }
}

struct FrameSpec {
    std::uint32_t src = 0x0A000001u;  // 10.0.0.1
    std::uint32_t dst = 0x08080808u;  // 8.8.8.8
    std::uint8_t proto = probe::kTcpProto;
    std::uint16_t sport = 40000;
    std::uint16_t dport = 443;
    int vlan = -1;  // <0 表示不带 802.1Q 标签
    std::uint16_t ip_id = 0x1234;
    std::uint16_t fragment_offset = 0;
    bool more_fragments = false;
    bool with_l4 = true;
    std::uint16_t ether_type = 0x0800;
    std::size_t payload_only = 0;
};

std::vector<std::uint8_t> build_frame(const FrameSpec& spec) {
    std::vector<std::uint8_t> frame;
    append_mac(frame);
    append_mac(frame);
    if (spec.vlan >= 0) {
        append_be16(frame, 0x8100);
        append_be16(frame, static_cast<std::uint16_t>(spec.vlan & 0x0FFF));
    }
    append_be16(frame, spec.ether_type);
    if (spec.ether_type != 0x0800) {
        for (std::size_t index = 0; index < spec.payload_only; ++index) {
            frame.push_back(0x00);
        }
        return frame;
    }
    const std::uint16_t total_length = static_cast<std::uint16_t>(spec.with_l4 ? 24 : 20);
    frame.push_back(0x45);
    frame.push_back(0x00);
    append_be16(frame, total_length);
    append_be16(frame, spec.ip_id);
    append_be16(frame, static_cast<std::uint16_t>(
                           (spec.more_fragments ? 0x2000 : 0) | (spec.fragment_offset & 0x1FFF)));
    frame.push_back(64);
    frame.push_back(spec.proto);
    append_be16(frame, 0x0000);
    append_be32(frame, spec.src);
    append_be32(frame, spec.dst);
    if (spec.with_l4) {
        append_be16(frame, spec.sport);
        append_be16(frame, spec.dport);
    }
    return frame;
}

probe::Rule make_rule(const std::string& src, const std::string& dst, std::uint16_t port,
                      std::uint8_t proto) {
    probe::Rule rule;
    rule.src_cidr = src;
    rule.dst_cidr = dst;
    rule.dst_port = port;
    rule.proto = proto;
    return rule;
}

struct CaptureLog {
    std::vector<std::vector<std::uint8_t>> forwarded;
    std::vector<std::vector<std::uint8_t>> dropped;
};

void capture_forward(void* context, probe::FrameView frame) {
    auto* log = static_cast<CaptureLog*>(context);
    log->forwarded.emplace_back(frame.data, frame.data + frame.size);
}

void capture_drop(void* context, probe::FrameView frame) {
    auto* log = static_cast<CaptureLog*>(context);
    log->dropped.emplace_back(frame.data, frame.data + frame.size);
}

struct Harness {
    NullLogger logger;
    std::unique_ptr<probe::IStats> stats;
    std::unique_ptr<probe::IFilter> filter;
    std::unique_ptr<probe::IFlowClassifier> flow;
    std::shared_ptr<const probe::FilterSnapshot> snapshot;
    CaptureLog captured;
    probe::FlowCallbacks callbacks;

    explicit Harness(const probe::FlowConfig& flow_config = probe::FlowConfig{},
                     bool default_allow = true) {
        callbacks.context = &captured;
        callbacks.forward = &capture_forward;
        callbacks.drop = &capture_drop;
        std::string error;
        stats = probe::create_stats(logger, error);
        if (!stats) {
            report_failure(__FILE__, __LINE__, "create_stats failed");
            return;
        }
        probe::FilterConfig filter_config;
        filter_config.default_allow_when_empty = default_allow;
        filter = probe::create_filter(filter_config, logger, error);
        if (!filter) {
            report_failure(__FILE__, __LINE__, "create_filter failed");
            return;
        }
        flow = probe::create_flow_classifier(flow_config, logger, *stats, error);
        if (!flow) {
            report_failure(__FILE__, __LINE__, "create_flow_classifier failed: " + error);
        }
    }

    void publish(const std::vector<probe::Rule>& rules) {
        if (!filter) {
            return;
        }
        probe::OpResult result;
        std::shared_ptr<const probe::FilterSnapshot> built = filter->build(rules, result);
        if (!built) {
            report_failure(__FILE__, __LINE__, "filter build failed: " + result.message);
            return;
        }
        filter->replace(built);
        snapshot = filter->current();
    }

    void classify(const std::vector<std::uint8_t>& frame, std::uint32_t ifindex = 0) {
        if (!flow) {
            return;
        }
        probe::FrameView view;
        view.data = frame.empty() ? nullptr : frame.data();
        view.size = frame.size();
        view.ifindex = ifindex;
        flow->classify(view, snapshot, callbacks);
    }

    probe::FlowCounters counters() const {
        return stats ? stats->snapshot().flow : probe::FlowCounters{};
    }
};

FrameSpec tcp_flow(std::uint32_t src, std::uint32_t dst, std::uint16_t sport,
                   std::uint16_t dport) {
    FrameSpec frame_spec;
    frame_spec.src = src;
    frame_spec.dst = dst;
    frame_spec.proto = probe::kTcpProto;
    frame_spec.sport = sport;
    frame_spec.dport = dport;
    return frame_spec;
}

void test_bidirectional_flow() {
    probe::FlowConfig config;
    Harness harness(config);
    CHECK_TRUE(harness.flow != nullptr);
    harness.publish({make_rule("10.0.0.1/32", "any", 443, probe::kTcpProto)});

    const std::vector<std::uint8_t> forward =
        build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 443));
    const std::vector<std::uint8_t> reverse =
        build_frame(tcp_flow(0x08080808u, 0x0A000001u, 443, 40000));

    harness.classify(forward);
    CHECK_EQ(harness.captured.forwarded.size(), static_cast<std::size_t>(1));
    CHECK_EQ(harness.captured.dropped.size(), static_cast<std::size_t>(0));
    probe::FlowCounters counters = harness.counters();
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.hits, static_cast<std::uint64_t>(0));
    CHECK_EQ(counters.active_flows, static_cast<std::uint64_t>(1));

    harness.classify(reverse);
    CHECK_EQ(harness.captured.forwarded.size(), static_cast<std::size_t>(2));
    counters = harness.counters();
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.hits, static_cast<std::uint64_t>(1));

    // 反向首包也能建流；正向包随后命中同一条流。
    Harness reverse_first(config);
    CHECK_TRUE(reverse_first.flow != nullptr);
    reverse_first.publish({make_rule("10.0.0.1/32", "any", 443, probe::kTcpProto)});
    reverse_first.classify(reverse);
    CHECK_EQ(reverse_first.captured.forwarded.size(), static_cast<std::size_t>(1));
    reverse_first.classify(forward);
    counters = reverse_first.counters();
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.hits, static_cast<std::uint64_t>(1));

    // dst_ip 作为客户端侧约束：正向包直接命中；回程包复用同一流（若反向首包，
    // 则按“包源端口 == dst_port”的交换五元组评估命中）。
    Harness dst_rule(config);
    CHECK_TRUE(dst_rule.flow != nullptr);
    dst_rule.publish({make_rule("any", "10.0.0.1/32", 443, probe::kTcpProto)});
    const std::vector<std::uint8_t> to_server =
        build_frame(tcp_flow(0x08080808u, 0x0A000001u, 40000, 443));
    const std::vector<std::uint8_t> from_server =
        build_frame(tcp_flow(0x0A000001u, 0x08080808u, 443, 40000));
    dst_rule.classify(to_server);
    dst_rule.classify(from_server);
    CHECK_EQ(dst_rule.captured.forwarded.size(), static_cast<std::size_t>(2));
    CHECK_EQ(dst_rule.counters().new_flows, static_cast<std::uint64_t>(1));
    CHECK_EQ(dst_rule.counters().hits, static_cast<std::uint64_t>(1));

    // 服务端侧规则的交换五元组回程也能作为首包建流。
    Harness dst_reverse_first(config);
    CHECK_TRUE(dst_reverse_first.flow != nullptr);
    dst_reverse_first.publish({make_rule("any", "10.0.0.1/32", 443, probe::kTcpProto)});
    dst_reverse_first.classify(from_server);
    dst_reverse_first.classify(to_server);
    CHECK_EQ(dst_reverse_first.captured.forwarded.size(), static_cast<std::size_t>(2));
    CHECK_EQ(dst_reverse_first.counters().new_flows, static_cast<std::uint64_t>(1));
    CHECK_EQ(dst_reverse_first.counters().hits, static_cast<std::uint64_t>(1));
}

void test_deny_cache() {
    Harness harness;
    CHECK_TRUE(harness.flow != nullptr);
    harness.publish({make_rule("any", "any", 443, probe::kTcpProto)});

    const std::vector<std::uint8_t> denied =
        build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 80));
    harness.classify(denied);
    harness.classify(denied);
    const std::vector<std::uint8_t> denied_reverse =
        build_frame(tcp_flow(0x08080808u, 0x0A000001u, 80, 40000));
    harness.classify(denied_reverse);

    CHECK_EQ(harness.captured.forwarded.size(), static_cast<std::size_t>(0));
    CHECK_EQ(harness.captured.dropped.size(), static_cast<std::size_t>(3));
    const probe::FlowCounters counters = harness.counters();
    CHECK_EQ(counters.denied, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.deny_cache_hits, static_cast<std::uint64_t>(2));
    CHECK_EQ(counters.deny_cache_entries, static_cast<std::uint64_t>(1));

    // 允许流不会进 deny cache。
    harness.classify(build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 443)));
    CHECK_EQ(harness.counters().new_flows, static_cast<std::uint64_t>(1));
}

void test_hot_reload() {
    Harness harness;
    CHECK_TRUE(harness.flow != nullptr);
    const std::vector<std::uint8_t> flow_a =
        build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 443));
    const std::vector<std::uint8_t> flow_b =
        build_frame(tcp_flow(0x0A000002u, 0x08080808u, 40001, 80));
    const std::vector<std::uint8_t> flow_c =
        build_frame(tcp_flow(0x0A000003u, 0x08080808u, 40002, 22));

    harness.publish({make_rule("any", "any", 443, probe::kTcpProto)});
    harness.classify(flow_a);
    CHECK_EQ(harness.counters().new_flows, static_cast<std::uint64_t>(1));

    // 新快照只允许 80：已允许的 A 保持到 idle timeout，新流 B 立即用新规则。
    harness.publish({make_rule("any", "any", 80, probe::kTcpProto)});
    harness.classify(flow_a);
    harness.classify(flow_b);
    probe::FlowCounters counters = harness.counters();
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(2));
    CHECK_EQ(counters.hits, static_cast<std::uint64_t>(1));
    CHECK_EQ(harness.captured.forwarded.size(), static_cast<std::size_t>(3));

    // C 被拒绝并进入 deny cache。
    harness.classify(flow_c);
    counters = harness.counters();
    CHECK_EQ(counters.denied, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.deny_cache_entries, static_cast<std::uint64_t>(1));

    // 热加载清空 deny cache：新规则允许 22 时 C 立即放行，不拆已允许的 A/B。
    harness.publish({make_rule("any", "any", 22, probe::kTcpProto)});
    harness.classify(flow_c);
    counters = harness.counters();
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(3));
    CHECK_EQ(counters.deny_cache_entries, static_cast<std::uint64_t>(0));
    harness.classify(flow_a);
    harness.classify(flow_b);
    counters = harness.counters();
    CHECK_EQ(counters.hits, static_cast<std::uint64_t>(3));
    CHECK_EQ(harness.captured.forwarded.size(), static_cast<std::size_t>(6));
    CHECK_EQ(harness.captured.dropped.size(), static_cast<std::size_t>(1));
}

void test_timeouts() {
    probe::FlowConfig config;
    config.tcp_idle_timeout_ms = 1000;
    config.udp_idle_timeout_ms = 500;
    Harness harness(config);
    CHECK_TRUE(harness.flow != nullptr);
    harness.publish({make_rule("any", "any", probe::kAnyPort, probe::kAnyProto)});

    g_now_ms = 1000;
    const std::vector<std::uint8_t> tcp =
        build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 443));
    harness.classify(tcp);
    CHECK_EQ(harness.counters().new_flows, static_cast<std::uint64_t>(1));

    g_now_ms = 1500;
    harness.classify(tcp);
    CHECK_EQ(harness.counters().hits, static_cast<std::uint64_t>(1));

    // 超过 idle timeout：先超时拆流，再按新流重建。
    g_now_ms = 2600;
    harness.classify(tcp);
    probe::FlowCounters counters = harness.counters();
    CHECK_EQ(counters.timeouts, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(2));
    CHECK_EQ(counters.active_flows, static_cast<std::uint64_t>(1));

    FrameSpec udp_spec;
    udp_spec.src = 0x0A000001u;
    udp_spec.dst = 0x08080808u;
    udp_spec.proto = probe::kUdpProto;
    udp_spec.sport = 40001;
    udp_spec.dport = 53;
    const std::vector<std::uint8_t> udp = build_frame(udp_spec);

    probe::FlowConfig udp_config;
    udp_config.tcp_idle_timeout_ms = 60000;
    udp_config.udp_idle_timeout_ms = 500;
    Harness udp_harness(udp_config);
    CHECK_TRUE(udp_harness.flow != nullptr);
    udp_harness.publish({make_rule("any", "any", probe::kAnyPort, probe::kAnyProto)});
    g_now_ms = 5000;
    udp_harness.classify(udp);
    CHECK_EQ(udp_harness.counters().new_flows, static_cast<std::uint64_t>(1));
    g_now_ms = 6100;
    udp_harness.classify(udp);
    counters = udp_harness.counters();
    CHECK_EQ(counters.timeouts, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(2));
}

void test_capacity_policies() {
    const std::vector<std::uint8_t> flow_a =
        build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 443));
    const std::vector<std::uint8_t> flow_b =
        build_frame(tcp_flow(0x0A000002u, 0x08080808u, 40001, 80));

    probe::FlowConfig closed_config;
    closed_config.max_flows = 1;
    closed_config.capacity_policy = probe::FlowPolicy::kFailClosed;
    Harness closed(closed_config);
    CHECK_TRUE(closed.flow != nullptr);
    closed.publish({make_rule("any", "any", probe::kAnyPort, probe::kAnyProto)});
    closed.classify(flow_a);
    closed.classify(flow_b);
    probe::FlowCounters counters = closed.counters();
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.capacity_drops, static_cast<std::uint64_t>(1));
    CHECK_EQ(closed.captured.dropped.size(), static_cast<std::size_t>(1));
    // 已有流继续。
    closed.classify(flow_a);
    CHECK_EQ(closed.counters().hits, static_cast<std::uint64_t>(1));

    probe::FlowConfig open_config = closed_config;
    open_config.capacity_policy = probe::FlowPolicy::kFailOpen;
    Harness open(open_config);
    CHECK_TRUE(open.flow != nullptr);
    open.publish({make_rule("any", "any", probe::kAnyPort, probe::kAnyProto)});
    open.classify(flow_a);
    open.classify(flow_b);
    counters = open.counters();
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(2));
    CHECK_EQ(counters.evictions, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.active_flows, static_cast<std::uint64_t>(1));
    CHECK_EQ(open.captured.dropped.size(), static_cast<std::size_t>(0));
    // 被淘汰流的下一个包可重建（并淘汰当前 LRU）。
    open.classify(flow_a);
    counters = open.counters();
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(3));
    CHECK_EQ(counters.evictions, static_cast<std::uint64_t>(2));
}

void test_internal_error_policies() {
    const std::vector<std::uint8_t> packet =
        build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 443));

    Harness open;
    CHECK_TRUE(open.flow != nullptr);
    open.publish({make_rule("any", "any", probe::kAnyPort, probe::kAnyProto)});
    probe::flow_testing::set_failure_injection(1);
    open.classify(packet);
    probe::flow_testing::set_failure_injection(0);
    CHECK_EQ(open.captured.forwarded.size(), static_cast<std::size_t>(1));
    CHECK_EQ(open.counters().internal_errors, static_cast<std::uint64_t>(1));
    CHECK_EQ(open.counters().new_flows, static_cast<std::uint64_t>(0));

    probe::FlowConfig closed_config;
    closed_config.internal_error_policy = probe::FlowPolicy::kFailClosed;
    Harness closed(closed_config);
    CHECK_TRUE(closed.flow != nullptr);
    closed.publish({make_rule("any", "any", probe::kAnyPort, probe::kAnyProto)});
    probe::flow_testing::set_failure_injection(1);
    closed.classify(packet);
    probe::flow_testing::set_failure_injection(0);
    CHECK_EQ(closed.captured.forwarded.size(), static_cast<std::size_t>(0));
    CHECK_EQ(closed.captured.dropped.size(), static_cast<std::size_t>(1));
    CHECK_EQ(closed.counters().internal_errors, static_cast<std::uint64_t>(1));

    // 分片关联路径不受 fail_open 影响：未关联分片始终 fail-closed。
    FrameSpec fragment_spec = tcp_flow(0x0A000001u, 0x08080808u, 40000, 443);
    fragment_spec.fragment_offset = 1;
    fragment_spec.more_fragments = true;
    const std::vector<std::uint8_t> fragment = build_frame(fragment_spec);
    Harness fragment_open;
    CHECK_TRUE(fragment_open.flow != nullptr);
    fragment_open.publish({make_rule("any", "any", probe::kAnyPort, probe::kAnyProto)});
    probe::flow_testing::set_failure_injection(2);
    fragment_open.classify(fragment);
    probe::flow_testing::set_failure_injection(0);
    CHECK_EQ(fragment_open.captured.forwarded.size(), static_cast<std::size_t>(0));
    CHECK_EQ(fragment_open.captured.dropped.size(), static_cast<std::size_t>(1));
    CHECK_EQ(fragment_open.counters().internal_errors, static_cast<std::uint64_t>(1));

    // 无快照：fail-closed + 审计 no_snapshot。
    Harness no_snapshot;
    CHECK_TRUE(no_snapshot.flow != nullptr);
    no_snapshot.classify(packet);
    CHECK_EQ(no_snapshot.captured.forwarded.size(), static_cast<std::size_t>(0));
    CHECK_EQ(no_snapshot.captured.dropped.size(), static_cast<std::size_t>(1));
    CHECK_EQ(no_snapshot.counters().no_snapshot, static_cast<std::uint64_t>(1));
    CHECK_EQ(no_snapshot.counters().internal_errors, static_cast<std::uint64_t>(0));
}

void test_icmp_non_ipv4_malformed_and_empty_rules() {
    Harness harness;
    CHECK_TRUE(harness.flow != nullptr);
    harness.publish({make_rule("10.0.0.1/32", "any", probe::kAnyPort, probe::kAnyProto)});

    FrameSpec icmp_request;
    icmp_request.src = 0x0A000001u;
    icmp_request.dst = 0x08080808u;
    icmp_request.proto = 1;
    icmp_request.with_l4 = false;
    FrameSpec icmp_reply = icmp_request;
    icmp_reply.src = icmp_request.dst;
    icmp_reply.dst = icmp_request.src;
    harness.classify(build_frame(icmp_request));
    harness.classify(build_frame(icmp_reply));
    CHECK_EQ(harness.captured.forwarded.size(), static_cast<std::size_t>(2));
    // ICMP 不建流表。
    CHECK_EQ(harness.counters().new_flows, static_cast<std::uint64_t>(0));
    CHECK_EQ(harness.counters().active_flows, static_cast<std::uint64_t>(0));

    // 端口规则不得命中 ICMP。
    Harness port_only;
    CHECK_TRUE(port_only.flow != nullptr);
    port_only.publish({make_rule("any", "any", 443, probe::kTcpProto)});
    port_only.classify(build_frame(icmp_request));
    CHECK_EQ(port_only.captured.dropped.size(), static_cast<std::size_t>(1));

    // 非 IPv4：全通配逐帧放行，不建流；端口规则不命中。
    FrameSpec ipv6_spec;
    ipv6_spec.ether_type = 0x86DD;
    ipv6_spec.payload_only = 40;
    const std::vector<std::uint8_t> ipv6 = build_frame(ipv6_spec);
    Harness wildcard;
    CHECK_TRUE(wildcard.flow != nullptr);
    wildcard.publish({make_rule("any", "any", probe::kAnyPort, probe::kAnyProto)});
    wildcard.classify(ipv6);
    CHECK_EQ(wildcard.captured.forwarded.size(), static_cast<std::size_t>(1));
    CHECK_EQ(wildcard.counters().new_flows, static_cast<std::uint64_t>(0));
    port_only.classify(ipv6);
    CHECK_EQ(port_only.captured.dropped.size(), static_cast<std::size_t>(2));

    // 畸形 IPv4：非空规则表下不命中任何规则（含全通配）。
    std::vector<std::uint8_t> malformed =
        build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 443));
    malformed.resize(14 + 12);
    wildcard.classify(malformed);
    CHECK_EQ(wildcard.captured.dropped.size(), static_cast<std::size_t>(1));
    CHECK_EQ(wildcard.counters().malformed_frames, static_cast<std::uint64_t>(1));

    // 空规则表：默认动作逐帧生效，不建流；热加载后下一帧立即用新规则。
    Harness empty_allow(probe::FlowConfig{}, true);
    CHECK_TRUE(empty_allow.flow != nullptr);
    empty_allow.publish({});
    empty_allow.classify(build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 443)));
    CHECK_EQ(empty_allow.captured.forwarded.size(), static_cast<std::size_t>(1));
    CHECK_EQ(empty_allow.counters().new_flows, static_cast<std::uint64_t>(0));
    empty_allow.publish({make_rule("any", "any", 443, probe::kTcpProto)});
    empty_allow.classify(build_frame(tcp_flow(0x0A000002u, 0x08080808u, 40001, 80)));
    CHECK_EQ(empty_allow.captured.dropped.size(), static_cast<std::size_t>(1));

    Harness empty_deny(probe::FlowConfig{}, false);
    CHECK_TRUE(empty_deny.flow != nullptr);
    empty_deny.publish({});
    empty_deny.classify(build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 443)));
    CHECK_EQ(empty_deny.captured.dropped.size(), static_cast<std::size_t>(1));
    CHECK_EQ(empty_deny.counters().denied, static_cast<std::uint64_t>(0));
    CHECK_EQ(empty_deny.counters().deny_cache_entries, static_cast<std::uint64_t>(0));
}

void test_vlan_flow_identity() {
    Harness harness;
    CHECK_TRUE(harness.flow != nullptr);
    harness.publish({make_rule("10.0.0.1/32", "any", 443, probe::kTcpProto)});

    FrameSpec untagged = tcp_flow(0x0A000001u, 0x08080808u, 40000, 443);
    FrameSpec vlan100 = untagged;
    vlan100.vlan = 100;
    FrameSpec vlan200 = untagged;
    vlan200.vlan = 200;
    FrameSpec reply_vlan100 = tcp_flow(0x08080808u, 0x0A000001u, 443, 40000);
    reply_vlan100.vlan = 100;
    FrameSpec reply_untagged = tcp_flow(0x08080808u, 0x0A000001u, 443, 40000);

    harness.classify(build_frame(untagged));
    harness.classify(build_frame(vlan100));
    harness.classify(build_frame(vlan200));
    CHECK_EQ(harness.counters().new_flows, static_cast<std::uint64_t>(3));
    harness.classify(build_frame(reply_vlan100));
    harness.classify(build_frame(reply_untagged));
    probe::FlowCounters counters = harness.counters();
    CHECK_EQ(counters.hits, static_cast<std::uint64_t>(2));
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(3));
}

void test_ifindex_flow_identity() {
    Harness harness;
    CHECK_TRUE(harness.flow != nullptr);
    harness.publish({make_rule("10.0.0.1/32", "any", 443, probe::kTcpProto)});

    const std::vector<std::uint8_t> forward =
        build_frame(tcp_flow(0x0A000001u, 0x08080808u, 40000, 443));
    const std::vector<std::uint8_t> reverse =
        build_frame(tcp_flow(0x08080808u, 0x0A000001u, 443, 40000));

    harness.classify(forward, 11);
    harness.classify(forward, 12);
    CHECK_EQ(harness.counters().new_flows, static_cast<std::uint64_t>(2));
    harness.classify(reverse, 11);
    harness.classify(reverse, 12);
    const probe::FlowCounters counters = harness.counters();
    CHECK_EQ(counters.hits, static_cast<std::uint64_t>(2));
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(2));
}

void test_fragment_association() {
    probe::FlowConfig config;
    config.fragment_window_ms = 1000;
    config.fragment_max_entries = 8;
    config.fragment_max_bytes = 1024 * 1024;
    Harness harness(config);
    CHECK_TRUE(harness.flow != nullptr);
    harness.publish({make_rule("any", "any", 443, probe::kTcpProto)});
    g_now_ms = 1000;

    FrameSpec non_first = tcp_flow(0x0A000001u, 0x08080808u, 40000, 443);
    non_first.fragment_offset = 1;
    non_first.more_fragments = true;
    non_first.ip_id = 7;
    const std::vector<std::uint8_t> buffered = build_frame(non_first);

    harness.classify(buffered);
    CHECK_EQ(harness.captured.forwarded.size(), static_cast<std::size_t>(0));
    CHECK_EQ(harness.captured.dropped.size(), static_cast<std::size_t>(0));
    probe::FlowCounters counters = harness.counters();
    CHECK_EQ(counters.fragments_buffered, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.buffered_fragments, static_cast<std::uint64_t>(1));

    FrameSpec first = tcp_flow(0x0A000001u, 0x08080808u, 40000, 443);
    first.more_fragments = true;
    first.ip_id = 7;
    harness.classify(build_frame(first));
    counters = harness.counters();
    CHECK_EQ(harness.captured.forwarded.size(), static_cast<std::size_t>(2));
    CHECK_EQ(harness.captured.dropped.size(), static_cast<std::size_t>(0));
    CHECK_EQ(counters.new_flows, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.fragments_released, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.buffered_fragments, static_cast<std::uint64_t>(0));

    // 首片先交付，缓存分片随后。
    const std::vector<std::uint8_t> first_bytes = build_frame(first);
    CHECK_TRUE(harness.captured.forwarded[0] == first_bytes);
    CHECK_TRUE(harness.captured.forwarded[1] == buffered);

    // 同一分片键的后续非首片直接复用关联决策。
    harness.classify(buffered);
    CHECK_EQ(harness.captured.forwarded.size(), static_cast<std::size_t>(3));

    // 拒绝流：缓存分片随首片判定一起丢弃。
    FrameSpec denied_non_first = non_first;
    denied_non_first.dport = 80;
    denied_non_first.ip_id = 8;
    harness.classify(build_frame(denied_non_first));
    CHECK_EQ(harness.counters().buffered_fragments, static_cast<std::uint64_t>(1));
    FrameSpec denied_first = first;
    denied_first.dport = 80;
    denied_first.ip_id = 8;
    harness.classify(build_frame(denied_first));
    counters = harness.counters();
    CHECK_EQ(harness.captured.dropped.size(), static_cast<std::size_t>(2));
    CHECK_EQ(counters.fragments_dropped, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.denied, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.buffered_fragments, static_cast<std::uint64_t>(0));

    // 未关联分片超时：整组丢弃并审计。
    FrameSpec expired = non_first;
    expired.ip_id = 9;
    g_now_ms = 2500;
    harness.classify(build_frame(expired));
    CHECK_EQ(harness.counters().buffered_fragments, static_cast<std::uint64_t>(1));
    g_now_ms = 3700;
    harness.classify(build_frame(expired));  // 先触发 sweep，再进入缓存判断
    counters = harness.counters();
    CHECK_EQ(counters.fragment_timeouts, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.fragments_dropped, static_cast<std::uint64_t>(2));
}

void test_fragment_overflow() {
    probe::FlowConfig config;
    config.fragment_max_entries = 1;
    config.fragment_max_bytes = 1024 * 1024;
    Harness harness(config);
    CHECK_TRUE(harness.flow != nullptr);
    harness.publish({make_rule("any", "any", probe::kAnyPort, probe::kAnyProto)});
    g_now_ms = 1000;

    FrameSpec first_spec = tcp_flow(0x0A000001u, 0x08080808u, 40000, 443);
    first_spec.fragment_offset = 1;
    first_spec.more_fragments = true;
    first_spec.ip_id = 1;
    harness.classify(build_frame(first_spec));
    CHECK_EQ(harness.counters().buffered_fragments, static_cast<std::uint64_t>(1));

    FrameSpec second_spec = first_spec;
    second_spec.ip_id = 2;
    harness.classify(build_frame(second_spec));
    const probe::FlowCounters counters = harness.counters();
    CHECK_EQ(counters.fragment_overflows, static_cast<std::uint64_t>(1));
    CHECK_EQ(counters.buffered_fragments, static_cast<std::uint64_t>(1));
    CHECK_EQ(harness.captured.dropped.size(), static_cast<std::size_t>(1));
}

}  // namespace

int main() {
    probe::flow_testing::set_monotonic_clock(&fake_clock);

    test_bidirectional_flow();
    test_deny_cache();
    test_hot_reload();
    test_timeouts();
    test_capacity_policies();
    test_internal_error_policies();
    test_icmp_non_ipv4_malformed_and_empty_rules();
    test_vlan_flow_identity();
    test_ifindex_flow_identity();
    test_fragment_association();
    test_fragment_overflow();

    probe::flow_testing::set_failure_injection(0);
    probe::flow_testing::set_monotonic_clock(nullptr);

    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("flow: all checks passed\n");
    return 0;
}
