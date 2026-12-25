// filter 模块单元测试（验收点见 docs/interfaces/04-module-split.md 4.1）。
// 零第三方依赖：自带最小断言，CI 里由 ctest 直接执行。

#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

#include "probe/filter.hpp"
#include "probe/rule.hpp"
#include "probe/types.hpp"
#include "probe/wire.hpp"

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
    std::uint32_t src = 0;
    std::uint32_t dst = 0;
    std::uint8_t proto = 6;
    std::uint16_t sport = 12345;
    std::uint16_t dport = 0;
    std::uint16_t fragment_offset = 0;
    bool more_fragments = false;
    std::uint16_t ip_id = 0x1234;
    bool with_l4 = true;
    bool vlan = false;
    std::uint16_t ether_type = 0x0800;
    std::size_t payload_only = 0;  // ether_type != 0x0800 时使用的哑载荷长度
};

std::vector<std::uint8_t> build_frame(const FrameSpec& spec) {
    std::vector<std::uint8_t> frame;
    append_mac(frame);
    append_mac(frame);
    if (spec.vlan) {
        append_be16(frame, 0x8100);
        append_be16(frame, 0x0064);  // VLAN id 100
    }
    append_be16(frame, spec.ether_type);
    if (spec.ether_type != 0x0800) {
        for (std::size_t index = 0; index < spec.payload_only; ++index) {
            frame.push_back(0x00);
        }
        return frame;
    }
    const std::uint16_t total_length = static_cast<std::uint16_t>(spec.with_l4 ? 24 : 20);
    frame.push_back(0x45);  // version 4, IHL 5
    frame.push_back(0x00);
    append_be16(frame, total_length);
    append_be16(frame, spec.ip_id);
    append_be16(frame, static_cast<std::uint16_t>(
                           (spec.more_fragments ? 0x2000 : 0) | (spec.fragment_offset & 0x1FFF)));
    frame.push_back(64);  // ttl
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

probe::FrameView view_of(const std::vector<std::uint8_t>& buffer) {
    probe::FrameView view;
    view.data = buffer.empty() ? nullptr : buffer.data();
    view.size = buffer.size();
    return view;
}

std::string canonical_status(probe::OpStatus status) {
    return std::string(probe::op_status_name(status));
}

probe::RuleInput make_input(const std::string& src, const std::string& dst,
                            const std::string& port, const std::string& proto) {
    probe::RuleInput input;
    input.src_ip = src;
    input.dst_ip = dst;
    input.dst_port = port;
    input.proto = proto;
    return input;
}

// ---------- 1.3 规范化 ----------

void test_normalize_valid(probe::IFilter& filter) {
    probe::Rule rule;
    probe::OpResult result = filter.normalize(make_input("10.0.0.0/8", "any", "443", "TCP"), rule);
    CHECK_TRUE(result.ok());
    CHECK_EQ(rule.src_cidr, std::string("10.0.0.0/8"));
    CHECK_EQ(rule.dst_cidr, std::string("any"));
    CHECK_EQ(rule.dst_port, static_cast<std::uint16_t>(443));
    CHECK_EQ(rule.proto, probe::kTcpProto);

    result = filter.normalize(make_input("10.1.2.3/8", "any", "any", "any"), rule);
    CHECK_TRUE(result.ok());
    CHECK_EQ(rule.src_cidr, std::string("10.0.0.0/8"));

    result = filter.normalize(make_input("192.168.1.10", "any", "any", "UDP"), rule);
    CHECK_TRUE(result.ok());
    CHECK_EQ(rule.src_cidr, std::string("192.168.1.10/32"));
    CHECK_EQ(rule.proto, probe::kUdpProto);

    result = filter.normalize(make_input("0.0.0.0/0", "any", "any", "aNy"), rule);
    CHECK_TRUE(result.ok());
    CHECK_EQ(rule.src_cidr, std::string("any"));
    CHECK_EQ(rule.proto, probe::kAnyProto);

    // 首尾空白允许，其余位置不允许。
    result = filter.normalize(make_input(" \t10.0.0.0/8\n", " any ", "1 ", " tcp "), rule);
    CHECK_TRUE(result.ok());
    CHECK_EQ(rule.src_cidr, std::string("10.0.0.0/8"));
    CHECK_EQ(rule.dst_port, static_cast<std::uint16_t>(1));
}

void test_normalize_invalid(probe::IFilter& filter) {
    probe::Rule rule;
    struct Case {
        probe::RuleInput input;
        const char* what;
    };
    const Case cases[] = {
        {make_input("2001:db8::1", "any", "any", "tcp"), "IPv6 must be rejected"},
        {make_input("10.0.0.0/33", "any", "any", "tcp"), "prefix 33"},
        {make_input("10.0.0.0 /8", "any", "any", "tcp"), "inner space"},
        {make_input("010.0.0.1", "any", "any", "tcp"), "leading zero octet"},
        {make_input("any/8", "any", "any", "tcp"), "any with prefix"},
        {make_input("", "any", "any", "tcp"), "empty src"},
        {make_input("10.0.0.1", "", "any", "tcp"), "empty dst"},
        {make_input("10.0.0.1", "any", "0", "tcp"), "port 0"},
        {make_input("10.0.0.1", "any", "+443", "tcp"), "port with sign"},
        {make_input("10.0.0.1", "any", "443-445", "tcp"), "port range"},
        {make_input("10.0.0.1", "any", "https", "tcp"), "port name"},
        {make_input("10.0.0.1", "any", "65536", "tcp"), "port too large"},
        {make_input("10.0.0.1", "any", "any", "icmp"), "unknown proto"},
        {make_input("10.0.0.1", "any", "any", ""), "empty proto"},
    };
    for (const Case& item : cases) {
        const probe::OpResult result = filter.normalize(item.input, rule);
        if (result.ok()) {
            report_failure(__FILE__, __LINE__, std::string("must reject: ") + item.what);
        } else if (result.status != probe::OpStatus::kInvalidArgument) {
            report_failure(__FILE__, __LINE__, std::string("wrong status for: ") + item.what);
        }
    }

    // 超长字段（> 128 字符）。
    const std::string long_field(129, 'a');
    const probe::OpResult long_result = filter.normalize(make_input(long_field, "any", "any", "any"),
                                                         rule);
    CHECK_FALSE(long_result.ok());
    CHECK_EQ(canonical_status(long_result.status),
             canonical_status(probe::OpStatus::kInvalidArgument));
}

// ---------- 快照构建、替换与上限 ----------

probe::Rule make_rule(const std::string& src, const std::string& dst, std::uint16_t port,
                      std::uint8_t proto, std::int64_t id = 0) {
    probe::Rule rule;
    rule.id = id;
    rule.src_cidr = src;
    rule.dst_cidr = dst;
    rule.dst_port = port;
    rule.proto = proto;
    return rule;
}

std::shared_ptr<const probe::FilterSnapshot> build_snapshot(probe::IFilter& filter,
                                                            const std::vector<probe::Rule>& rules) {
    probe::OpResult result;
    std::shared_ptr<const probe::FilterSnapshot> snapshot = filter.build(rules, result);
    if (!snapshot) {
        report_failure(__FILE__, __LINE__,
                       std::string("build failed unexpectedly: ") + result.message);
    }
    return snapshot;
}

void test_snapshot_lifecycle(probe::IFilter& filter) {
    // 构造后即持有空快照，current() 不会返回 nullptr。
    std::shared_ptr<const probe::FilterSnapshot> initial = filter.current();
    CHECK_TRUE(initial != nullptr);
    if (initial != nullptr) {
        CHECK_EQ(initial->rule_count(), static_cast<std::size_t>(0));
        CHECK_TRUE(initial->default_allow());
    }

    std::vector<probe::Rule> rules;
    rules.push_back(make_rule("10.0.0.0/8", "any", 443, probe::kTcpProto, 1));
    rules.push_back(make_rule("any", "any", probe::kAnyPort, probe::kAnyProto, 2));
    std::shared_ptr<const probe::FilterSnapshot> snapshot = build_snapshot(filter, rules);
    CHECK_TRUE(snapshot != nullptr);
    if (snapshot != nullptr) {
        CHECK_EQ(snapshot->rule_count(), static_cast<std::size_t>(2));
    }

    filter.replace(snapshot);
    CHECK_EQ(filter.current()->rule_count(), static_cast<std::size_t>(2));
    // 旧快照仍然可用（不可变语义）。
    CHECK_EQ(initial->rule_count(), static_cast<std::size_t>(0));

    // 空规则集是合法快照，语义回到默认动作。
    std::shared_ptr<const probe::FilterSnapshot> empty = build_snapshot(filter, {});
    CHECK_TRUE(empty != nullptr);
    if (empty != nullptr) {
        CHECK_EQ(empty->rule_count(), static_cast<std::size_t>(0));
    }
}

void test_snapshot_limits() {
    NullLogger logger;
    probe::FilterConfig config;
    config.max_rules = 1;
    std::string error;
    std::unique_ptr<probe::IFilter> filter = probe::create_filter(config, logger, error);
    CHECK_TRUE(filter != nullptr);
    if (filter == nullptr) {
        return;
    }

    std::vector<probe::Rule> rules;
    rules.push_back(make_rule("any", "any", probe::kAnyPort, probe::kAnyProto, 1));
    rules.push_back(make_rule("any", "any", probe::kAnyPort, probe::kAnyProto, 2));
    probe::OpResult result;
    std::shared_ptr<const probe::FilterSnapshot> snapshot = filter->build(rules, result);
    CHECK_TRUE(snapshot == nullptr);
    CHECK_EQ(canonical_status(result.status),
             canonical_status(probe::OpStatus::kLimitExceeded));

    // 非规范数据（库里被外部破坏）→ kStorageError。
    std::vector<probe::Rule> dirty;
    dirty.push_back(make_rule("10.1.2.3/8", "any", probe::kAnyPort, probe::kAnyProto, 7));
    probe::OpResult dirty_result;
    CHECK_TRUE(filter->build(dirty, dirty_result) == nullptr);
    CHECK_EQ(canonical_status(dirty_result.status),
             canonical_status(probe::OpStatus::kStorageError));
}

// ---------- 2.3 / 2.4 匹配语义 ----------

void test_matches(probe::IFilter& filter) {
    // 规则 A：10.0.0.0/8 → any，目的端口 443，TCP
    std::vector<probe::Rule> rules;
    rules.push_back(make_rule("10.0.0.0/8", "any", 443, probe::kTcpProto));
    std::shared_ptr<const probe::FilterSnapshot> only_port = build_snapshot(filter, rules);

    FrameSpec spec;
    spec.src = 0x0A010203u;  // 10.1.2.3
    spec.dst = 0x08080808u;  // 8.8.8.8
    spec.proto = probe::kTcpProto;
    spec.dport = 443;
    const std::vector<std::uint8_t> tcp_frame = build_frame(spec);
    CHECK_TRUE(only_port->matches(view_of(tcp_frame)));

    FrameSpec udp_spec = spec;
    udp_spec.proto = probe::kUdpProto;
    const std::vector<std::uint8_t> udp_frame = build_frame(udp_spec);
    CHECK_FALSE(only_port->matches(view_of(udp_frame)));

    // 非首分片：端口规则不命中，IP+协议规则命中。
    FrameSpec fragment = spec;
    fragment.fragment_offset = 1;
    const std::vector<std::uint8_t> fragment_frame = build_frame(fragment);
    CHECK_FALSE(only_port->matches(view_of(fragment_frame)));

    std::vector<probe::Rule> ip_proto_rules;
    ip_proto_rules.push_back(make_rule("10.0.0.0/8", "any", probe::kAnyPort, probe::kTcpProto));
    std::shared_ptr<const probe::FilterSnapshot> ip_proto = build_snapshot(filter, ip_proto_rules);
    CHECK_TRUE(ip_proto->matches(view_of(fragment_frame)));

    // ICMP 帧（无端口）：带端口的规则不命中，纯 IP 规则命中。
    FrameSpec icmp_spec;
    icmp_spec.src = 0x0A010203u;
    icmp_spec.dst = 0x08080808u;
    icmp_spec.proto = 1;
    icmp_spec.with_l4 = false;
    const std::vector<std::uint8_t> icmp_frame = build_frame(icmp_spec);
    CHECK_FALSE(only_port->matches(view_of(icmp_frame)));

    std::vector<probe::Rule> icmp_rules;
    icmp_rules.push_back(make_rule("10.0.0.0/8", "any", probe::kAnyPort, probe::kAnyProto));
    std::shared_ptr<const probe::FilterSnapshot> icmp_snapshot = build_snapshot(filter, icmp_rules);
    CHECK_TRUE(icmp_snapshot->matches(view_of(icmp_frame)));

    // 单层 VLAN 内的 IPv4/TCP 443 命中。
    FrameSpec vlan_spec = spec;
    vlan_spec.vlan = true;
    const std::vector<std::uint8_t> vlan_frame = build_frame(vlan_spec);
    CHECK_TRUE(only_port->matches(view_of(vlan_frame)));

    // IPv6：只有四元素全 any 的规则命中。
    FrameSpec ipv6_spec;
    ipv6_spec.ether_type = 0x86DD;
    ipv6_spec.payload_only = 40;
    const std::vector<std::uint8_t> ipv6_frame = build_frame(ipv6_spec);
    std::vector<probe::Rule> wildcard_rules;
    wildcard_rules.push_back(make_rule("any", "any", probe::kAnyPort, probe::kAnyProto));
    std::shared_ptr<const probe::FilterSnapshot> wildcard = build_snapshot(filter, wildcard_rules);
    CHECK_TRUE(wildcard->matches(view_of(ipv6_frame)));
    CHECK_FALSE(only_port->matches(view_of(ipv6_frame)));

    // 非 IPv4 而不带全通配规则 → 不命中（含 ARP）。
    FrameSpec arp_spec;
    arp_spec.ether_type = 0x0806;
    arp_spec.payload_only = 28;
    const std::vector<std::uint8_t> arp_frame = build_frame(arp_spec);
    CHECK_FALSE(icmp_snapshot->matches(view_of(arp_frame)));

    // QinQ（0x88a8）按非 IPv4 处理：只有全通配规则命中。
    FrameSpec qinq_spec;
    qinq_spec.vlan = true;  // 外层 0x8100，内层 0x88a8（QinQ）
    qinq_spec.ether_type = 0x88A8;
    qinq_spec.payload_only = 40;
    const std::vector<std::uint8_t> qinq_frame = build_frame(qinq_spec);
    CHECK_TRUE(wildcard->matches(view_of(qinq_frame)));
    CHECK_FALSE(only_port->matches(view_of(qinq_frame)));

    // 截断帧（< 14 字节）即使有全通配规则也不命中。
    const std::vector<std::uint8_t> short_frame(10, 0x00);
    CHECK_FALSE(wildcard->matches(view_of(short_frame)));

    // IPv4 首部被截断（声明的 total_length 超过实际抓到的长度且不足 20 字节首部）。
    std::vector<std::uint8_t> truncated = build_frame(spec);
    truncated.resize(14 + 12);
    CHECK_FALSE(only_port->matches(view_of(truncated)));

    // 空规则表：按默认动作处理，包括截断帧与非 IPv4。
    std::shared_ptr<const probe::FilterSnapshot> empty = build_snapshot(filter, {});
    CHECK_TRUE(empty->matches(view_of(short_frame)));
    CHECK_TRUE(empty->matches(view_of(ipv6_frame)));
}

void test_match_without_port_parsing(probe::IFilter& filter) {
    // 目的 IP 约束 + 端口 any：只按 IP 匹配，TCP/UDP 均可。
    std::vector<probe::Rule> rules;
    rules.push_back(make_rule("any", "8.8.8.0/24", probe::kAnyPort, probe::kAnyProto));
    std::shared_ptr<const probe::FilterSnapshot> snapshot = build_snapshot(filter, rules);

    FrameSpec spec;
    spec.src = 0x0A010203u;
    spec.dst = 0x08080808u;
    spec.proto = probe::kUdpProto;
    spec.dport = 53;
    const std::vector<std::uint8_t> frame = build_frame(spec);
    CHECK_TRUE(snapshot->matches(view_of(frame)));

    FrameSpec other = spec;
    other.dst = 0x01010101u;  // 1.1.1.1 不在 8.8.8.0/24
    const std::vector<std::uint8_t> other_frame = build_frame(other);
    CHECK_FALSE(snapshot->matches(view_of(other_frame)));
}

void test_default_allow_configuration() {
    NullLogger logger;
    probe::FilterConfig config;
    config.default_allow_when_empty = false;
    std::string error;
    std::unique_ptr<probe::IFilter> filter = probe::create_filter(config, logger, error);
    CHECK_TRUE(filter != nullptr);
    if (filter == nullptr) {
        return;
    }
    CHECK_FALSE(filter->current()->default_allow());

    FrameSpec spec;
    spec.src = 0x0A010203u;
    spec.dst = 0x08080808u;
    spec.proto = probe::kTcpProto;
    spec.dport = 443;
    const std::vector<std::uint8_t> frame = build_frame(spec);
    CHECK_FALSE(filter->current()->matches(view_of(frame)));
}

// FEAT-01：正向 + 交换五元组回程两次评估；canonical 方向不参与规则语义。
void test_bidirectional_matches(probe::IFilter& filter) {
    // 规则语义：src_ip=客户端，dst_ip=服务端，dst_port=服务端端口。
    std::vector<probe::Rule> src_rules;
    src_rules.push_back(make_rule("10.0.0.0/8", "any", 443, probe::kTcpProto));
    std::shared_ptr<const probe::FilterSnapshot> src_snapshot =
        build_snapshot(filter, src_rules);

    FrameSpec forward;
    forward.src = 0x0A010203u;   // 10.1.2.3 客户端
    forward.dst = 0x08080808u;   // 8.8.8.8 服务端
    forward.proto = probe::kTcpProto;
    forward.sport = 40000;
    forward.dport = 443;
    const std::vector<std::uint8_t> forward_frame = build_frame(forward);
    CHECK_TRUE(src_snapshot->matches(view_of(forward_frame)));
    CHECK_TRUE(src_snapshot->matches_flow(view_of(forward_frame)));

    FrameSpec reverse = forward;
    reverse.src = forward.dst;
    reverse.dst = forward.src;
    reverse.sport = 443;
    reverse.dport = 40000;
    const std::vector<std::uint8_t> reverse_frame = build_frame(reverse);
    CHECK_FALSE(src_snapshot->matches(view_of(reverse_frame)));
    CHECK_TRUE(src_snapshot->matches_flow(view_of(reverse_frame)));

    FrameSpec unrelated = forward;
    unrelated.src = 0x01020304u;  // 1.2.3.4 不在客户端 CIDR
    const std::vector<std::uint8_t> unrelated_frame = build_frame(unrelated);
    CHECK_FALSE(src_snapshot->matches(view_of(unrelated_frame)));
    CHECK_FALSE(src_snapshot->matches_flow(view_of(unrelated_frame)));

    // dst_ip 约束（客户端任意）：回程包按“包源端口 == dst_port”命中。
    std::vector<probe::Rule> dst_rules;
    dst_rules.push_back(make_rule("any", "10.0.0.1/32", 443, probe::kTcpProto));
    std::shared_ptr<const probe::FilterSnapshot> dst_snapshot =
        build_snapshot(filter, dst_rules);
    FrameSpec to_server;
    to_server.src = 0xC0000205u;  // 192.0.2.5
    to_server.dst = 0x0A000001u;  // 10.0.0.1
    to_server.proto = probe::kTcpProto;
    to_server.sport = 5555;
    to_server.dport = 443;
    CHECK_TRUE(dst_snapshot->matches_flow(view_of(build_frame(to_server))));

    FrameSpec from_server = to_server;
    from_server.src = to_server.dst;
    from_server.dst = to_server.src;
    from_server.sport = 443;
    from_server.dport = 5555;
    CHECK_FALSE(dst_snapshot->matches(view_of(build_frame(from_server))));
    CHECK_TRUE(dst_snapshot->matches_flow(view_of(build_frame(from_server))));

    FrameSpec wrong_source_port = from_server;
    wrong_source_port.sport = 444;
    CHECK_FALSE(dst_snapshot->matches_flow(view_of(build_frame(wrong_source_port))));

    // UDP + 双 CIDR：正反两向都允许。
    std::vector<probe::Rule> udp_rules;
    udp_rules.push_back(make_rule("10.0.0.0/8", "192.168.0.0/16", 53, probe::kUdpProto));
    std::shared_ptr<const probe::FilterSnapshot> udp_snapshot = build_snapshot(filter, udp_rules);
    FrameSpec udp_forward;
    udp_forward.src = 0x0A010203u;
    udp_forward.dst = 0xC0A80505u;  // 192.168.5.5
    udp_forward.proto = probe::kUdpProto;
    udp_forward.sport = 40000;
    udp_forward.dport = 53;
    CHECK_TRUE(udp_snapshot->matches_flow(view_of(build_frame(udp_forward))));
    FrameSpec udp_reverse = udp_forward;
    udp_reverse.src = udp_forward.dst;
    udp_reverse.dst = udp_forward.src;
    udp_reverse.sport = 53;
    udp_reverse.dport = 40000;
    CHECK_FALSE(udp_snapshot->matches(view_of(build_frame(udp_reverse))));
    CHECK_TRUE(udp_snapshot->matches_flow(view_of(build_frame(udp_reverse))));

    // ICMP 无端口：只可能命中 any 端口/协议规则；回程同样按 IP 交换评估。
    std::vector<probe::Rule> icmp_rules;
    icmp_rules.push_back(make_rule("10.0.0.1/32", "any", probe::kAnyPort, probe::kAnyProto));
    std::shared_ptr<const probe::FilterSnapshot> icmp_snapshot =
        build_snapshot(filter, icmp_rules);
    FrameSpec icmp_request;
    icmp_request.src = 0x0A000001u;
    icmp_request.dst = 0x08080808u;
    icmp_request.proto = 1;
    icmp_request.with_l4 = false;
    CHECK_TRUE(icmp_snapshot->matches_flow(view_of(build_frame(icmp_request))));
    FrameSpec icmp_reply = icmp_request;
    icmp_reply.src = icmp_request.dst;
    icmp_reply.dst = icmp_request.src;
    CHECK_FALSE(icmp_snapshot->matches(view_of(build_frame(icmp_reply))));
    CHECK_TRUE(icmp_snapshot->matches_flow(view_of(build_frame(icmp_reply))));

    // 带端口规则不得命中 ICMP。
    std::vector<probe::Rule> port_rules;
    port_rules.push_back(make_rule("10.0.0.0/8", "any", 443, probe::kTcpProto));
    std::shared_ptr<const probe::FilterSnapshot> port_snapshot =
        build_snapshot(filter, port_rules);
    CHECK_FALSE(port_snapshot->matches_flow(view_of(build_frame(icmp_request))));

    // 非首分片不解析端口：端口规则不命中；IP+协议规则仍命中。
    FrameSpec fragment = forward;
    fragment.fragment_offset = 1;
    CHECK_FALSE(port_snapshot->matches_flow(view_of(build_frame(fragment))));
    std::vector<probe::Rule> ip_proto_rules;
    ip_proto_rules.push_back(make_rule("10.0.0.0/8", "any", probe::kAnyPort,
                                       probe::kTcpProto));
    CHECK_TRUE(build_snapshot(filter, ip_proto_rules)->matches_flow(view_of(build_frame(fragment))));

    // 非 IPv4 只被全通配规则命中；畸形 IPv4 不命中。
    std::vector<probe::Rule> wildcard_rules;
    wildcard_rules.push_back(
        make_rule("any", "any", probe::kAnyPort, probe::kAnyProto));
    std::shared_ptr<const probe::FilterSnapshot> wildcard =
        build_snapshot(filter, wildcard_rules);
    FrameSpec ipv6_spec;
    ipv6_spec.ether_type = 0x86DD;
    ipv6_spec.payload_only = 40;
    CHECK_TRUE(wildcard->matches_flow(view_of(build_frame(ipv6_spec))));
    CHECK_FALSE(port_snapshot->matches_flow(view_of(build_frame(ipv6_spec))));

    std::vector<std::uint8_t> malformed = build_frame(forward);
    malformed.resize(14 + 12);
    CHECK_FALSE(wildcard->matches_flow(view_of(malformed)));

    // 规则表为空：沿用 default_allow（含截断帧），与 matches() 一致。
    std::shared_ptr<const probe::FilterSnapshot> empty = build_snapshot(filter, {});
    const std::vector<std::uint8_t> short_frame(10, 0x00);
    CHECK_TRUE(empty->matches_flow(view_of(short_frame)));
}

// A19：畸形/截断 IPv4 不命中任何规则（含全通配），防残帧绕过四元组过滤。
void test_malformed_ipv4_never_matches(probe::IFilter& filter) {
    std::vector<probe::Rule> rules;
    rules.push_back(make_rule("any", "any", probe::kAnyPort, probe::kAnyProto));
    std::shared_ptr<const probe::FilterSnapshot> wildcard = build_snapshot(filter, rules);

    FrameSpec spec;
    spec.src = 0x0A010203u;
    spec.dst = 0x08080808u;
    spec.proto = probe::kTcpProto;
    spec.dport = 443;
    const std::vector<std::uint8_t> good = build_frame(spec);

    // 1) EtherType=0x0800，但抓到的数据不足 20 字节 IP 首部
    std::vector<std::uint8_t> truncated = good;
    truncated.resize(14 + 12);
    CHECK_FALSE(wildcard->matches(view_of(truncated)));

    // 2) EtherType=0x0800，version 字段是 6（畸形）
    std::vector<std::uint8_t> bad_version = good;
    bad_version[14] = 0x65;
    CHECK_FALSE(wildcard->matches(view_of(bad_version)));

    // 3) IHL < 5（首部长度 16 字节）
    std::vector<std::uint8_t> bad_ihl = good;
    bad_ihl[14] = 0x44;
    CHECK_FALSE(wildcard->matches(view_of(bad_ihl)));

    // 4) total_length 小于首部长度（畸形）
    std::vector<std::uint8_t> bad_total = good;
    bad_total[16] = 0x00;
    bad_total[17] = 0x0A;  // total_length = 10 < 20
    CHECK_FALSE(wildcard->matches(view_of(bad_total)));

    // 5) 单层 VLAN 内层的 IPv4 首部残缺：同样不得命中
    FrameSpec vlan_spec = spec;
    vlan_spec.vlan = true;
    std::vector<std::uint8_t> vlan_truncated = build_frame(vlan_spec);
    vlan_truncated.resize(18 + 12);
    CHECK_FALSE(wildcard->matches(view_of(vlan_truncated)));

    // 6) 对照：以太头完整且 EtherType 明确非 IPv4 的帧，仍由全通配放行
    FrameSpec ipv6_spec;
    ipv6_spec.ether_type = 0x86DD;
    ipv6_spec.payload_only = 40;
    CHECK_TRUE(wildcard->matches(view_of(build_frame(ipv6_spec))));
    FrameSpec arp_spec;
    arp_spec.ether_type = 0x0806;
    arp_spec.payload_only = 28;
    CHECK_TRUE(wildcard->matches(view_of(build_frame(arp_spec))));

    // 7) 正常 IPv4 帧仍命中全通配
    CHECK_TRUE(wildcard->matches(view_of(good)));
}

}  // namespace

int main() {
    NullLogger logger;
    probe::FilterConfig config;
    std::string error;
    std::unique_ptr<probe::IFilter> filter = probe::create_filter(config, logger, error);

    test_normalize_valid(*filter);
    test_normalize_invalid(*filter);
    test_snapshot_lifecycle(*filter);
    test_snapshot_limits();
    test_matches(*filter);
    test_bidirectional_matches(*filter);
    test_malformed_ipv4_never_matches(*filter);
    test_match_without_port_parsing(*filter);
    test_default_allow_configuration();

    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("filter: all checks passed\n");
    return 0;
}
