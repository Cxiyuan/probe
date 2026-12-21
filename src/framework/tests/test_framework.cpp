#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "logger.hpp"
#include "probe/config.hpp"
#include "probe/network.hpp"
#include "probe/types.hpp"
#include "probe/wire.hpp"
#include "rule_service.hpp"

namespace {

int g_failures = 0;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition)) {                                                    \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__,        \
                         __LINE__, #condition);                                \
            ++g_failures;                                                      \
        }                                                                      \
    } while (false)

class NullLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string&) override {}
};

class FakeSnapshot final : public probe::FilterSnapshot {
public:
    FakeSnapshot(std::size_t count, bool allow)
        : count_(count), default_allow_(allow) {}

    bool matches(probe::FrameView) const noexcept override { return false; }
    std::size_t rule_count() const noexcept override { return count_; }
    bool default_allow() const noexcept override { return default_allow_; }

private:
    std::size_t count_;
    bool default_allow_;
};

class FakeFilter final : public probe::IFilter {
public:
    probe::OpResult normalize(const probe::RuleInput& input, probe::Rule& output) override {
        if (input.proto == "bad") {
            return probe::OpResult::failure(probe::OpStatus::kInvalidArgument, "bad proto");
        }
        output = probe::Rule{};
        output.src_cidr = input.src_ip.empty() ? "any" : input.src_ip;
        output.dst_cidr = input.dst_ip.empty() ? "any" : input.dst_ip;
        output.dst_port = (input.dst_port.empty() || input.dst_port == "any")
                              ? 0
                              : static_cast<std::uint16_t>(std::stoi(input.dst_port));
        if (input.proto == "tcp") {
            output.proto = probe::kTcpProto;
        } else if (input.proto == "udp") {
            output.proto = probe::kUdpProto;
        } else {
            output.proto = probe::kAnyProto;
        }
        return probe::OpResult::success();
    }

    std::shared_ptr<const probe::FilterSnapshot> build(const std::vector<probe::Rule>& rules,
                                                       probe::OpResult& result) override {
        ++build_calls;
        last_built_rule_count = rules.size();
        if (fail_build) {
            result = probe::OpResult::failure(probe::OpStatus::kInternal, "build failed");
            return nullptr;
        }
        result = probe::OpResult::success();
        return std::make_shared<FakeSnapshot>(rules.size(), default_allow);
    }

    std::shared_ptr<const probe::FilterSnapshot> current() const override {
        std::lock_guard<std::mutex> lock(mutex_);
        return snapshot_;
    }

    void replace(std::shared_ptr<const probe::FilterSnapshot> snapshot) override {
        std::lock_guard<std::mutex> lock(mutex_);
        ++replace_calls;
        last_replaced_rule_count = snapshot ? snapshot->rule_count() : 0;
        snapshot_ = std::move(snapshot);
    }

    bool fail_build = false;
    bool default_allow = true;
    int build_calls = 0;
    int replace_calls = 0;
    std::size_t last_built_rule_count = 0;
    std::size_t last_replaced_rule_count = 0;

private:
    mutable std::mutex mutex_;
    std::shared_ptr<const probe::FilterSnapshot> snapshot_;
};

class FakeStore final : public probe::IStore {
public:
    probe::OpResult open() override { return probe::OpResult::success(); }
    void close() override {}

    probe::OpResult list_rules(std::vector<probe::Rule>& out) override {
        ++list_calls;
        if (!list_result.ok()) {
            return list_result;
        }
        out = rules;
        return probe::OpResult::success();
    }

    probe::OpResult insert_rule(probe::Rule& rule) override {
        ++insert_calls;
        if (!insert_result.ok()) {
            return insert_result;
        }
        rule.id = next_id++;
        rule.created_at = "2026-12-21T00:00:00.000Z";
        rule.updated_at = rule.created_at;
        rules.push_back(rule);
        return probe::OpResult::success();
    }

    probe::OpResult update_rule(probe::Rule& rule) override {
        ++update_calls;
        if (!update_result.ok()) {
            return update_result;
        }
        for (auto& existing : rules) {
            if (existing.id == rule.id) {
                rule.updated_at = "2026-12-21T00:00:01.000Z";
                existing = rule;
                return probe::OpResult::success();
            }
        }
        return probe::OpResult::failure(probe::OpStatus::kNotFound, "not found");
    }

    probe::OpResult delete_rules(const std::vector<std::int64_t>& ids,
                                 std::size_t& deleted) override {
        ++delete_calls;
        if (!delete_result.ok()) {
            return delete_result;
        }
        deleted = 0;
        std::vector<probe::Rule> remaining;
        for (const auto& rule : rules) {
            bool matched = false;
            for (const std::int64_t id : ids) {
                if (rule.id == id) {
                    matched = true;
                    break;
                }
            }
            if (matched) {
                ++deleted;
            } else {
                remaining.push_back(rule);
            }
        }
        rules = std::move(remaining);
        return probe::OpResult::success();
    }

    std::vector<probe::Rule> rules;
    std::int64_t next_id = 1;
    int list_calls = 0;
    int insert_calls = 0;
    int update_calls = 0;
    int delete_calls = 0;
    probe::OpResult list_result;
    probe::OpResult insert_result;
    probe::OpResult update_result;
    probe::OpResult delete_result;
};

bool run_parse(const std::vector<std::string>& args, probe::CliOptions& options,
               std::string& error) {
    std::vector<char*> argv;
    argv.reserve(args.size());
    for (const auto& arg : args) {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    return probe::parse_cli(static_cast<int>(argv.size()), argv.data(), options, error);
}

void test_log_levels() {
    probe::LogLevel level = probe::LogLevel::kInfo;
    CHECK(probe::parse_log_level("INFO", level));
    CHECK(level == probe::LogLevel::kInfo);
    CHECK(probe::parse_log_level("Warning", level));
    CHECK(level == probe::LogLevel::kWarn);
    CHECK(probe::parse_log_level("error", level));
    CHECK(level == probe::LogLevel::kError);
    CHECK(!probe::parse_log_level("nope", level));
}

void test_cli() {
    probe::CliOptions options;
    std::string error;
    CHECK(run_parse({"probe-interface", "--iface", "eth0", "--db=/tmp/probe.db", "--api",
                     "127.0.0.1:9000", "--sysfs-root", "/tmp/fake-sys", "--log-level", "debug"},
                    options, error));
    CHECK(options.iface == "eth0");
    CHECK(options.db_path == "/tmp/probe.db");
    CHECK(options.api_host == "127.0.0.1");
    CHECK(options.api_port == 9000);
    CHECK(options.sysfs_root == "/tmp/fake-sys");
    CHECK(options.log_level == "debug");

    probe::CliOptions help_options;
    CHECK(run_parse({"probe-interface", "--help"}, help_options, error));
    CHECK(help_options.help);

    probe::CliOptions bad_options;
    error.clear();
    CHECK(!run_parse({"probe-interface", "--bogus"}, bad_options, error));
    CHECK(!error.empty());

    probe::CliOptions bad_api;
    error.clear();
    CHECK(!run_parse({"probe-interface", "--api", "127.0.0.1"}, bad_api, error));
    CHECK(!run_parse({"probe-interface", "--api", "127.0.0.1:70000"}, bad_api, error));
}

std::filesystem::path write_temp_config(const std::string& name, const std::string& content) {
    const auto path = std::filesystem::temp_directory_path() / name;
    std::ofstream output(path);
    output << content;
    return path;
}

void write_text_file(const std::filesystem::path& path, const std::string& text) {
    std::ofstream output(path);
    output << text;
}

void test_config_file() {
    const auto path = write_temp_config("probe-framework-test.json", R"json({
  "capture": {"interface": "any"},
  "dispatch": {
    "engines": {"zeek": {"veth": "vzek0", "peer": "vzek1"}},
    "health_interval_ms": 250
  },
  "api": {"port": 9001},
  "platform": {"sysfs_root": "/tmp/fake-sys"},
  "log": {"level": "debug"}
})json");

    probe::CliOptions options;
    options.config_path = path.string();
    probe::AppConfig config;
    std::string error;
    CHECK(probe::load_config(options, config, error));
    CHECK(config.capture.interface_name == "any");
    CHECK(config.dispatch.endpoints[probe::engine_index(probe::Engine::kZeek)].veth == "vzek0");
    CHECK(config.dispatch.endpoints[probe::engine_index(probe::Engine::kDpi)].veth == "tcap-dpi0");
    CHECK(config.dispatch.health_interval_ms == 250);
    CHECK(config.api.port == 9001);
    CHECK(config.platform.sysfs_root == "/tmp/fake-sys");
    CHECK(config.log_level == probe::LogLevel::kDebug);

    std::filesystem::remove(path);

    const auto missing_iface = write_temp_config("probe-framework-test-missing.json",
                                                 R"json({"capture": {}})json");
    probe::CliOptions without_iface;
    without_iface.config_path = missing_iface.string();
    probe::AppConfig invalid;
    error.clear();
    CHECK(!probe::load_config(without_iface, invalid, error));
    CHECK(!error.empty());
    std::filesystem::remove(missing_iface);

    const auto bad_key = write_temp_config(
        "probe-framework-test-bad-key.json",
        R"json({"capture": {"interface": "any", "bogus": 1}})json");
    probe::CliOptions with_bad_key;
    with_bad_key.config_path = bad_key.string();
    error.clear();
    CHECK(!probe::load_config(with_bad_key, invalid, error));
    std::filesystem::remove(bad_key);
}

void test_config_json_output() {
    probe::AppConfig config;
    config.capture.interface_name = "eth0";
    config.api.port = 8790;
    std::string output;
    std::string error;
    CHECK(probe::config_to_json(config, output, error));
    const auto parsed = nlohmann::json::parse(output);
    CHECK(parsed.at("capture").at("interface") == "eth0");
    CHECK(parsed.at("api").at("port") == 8790);
    CHECK(parsed.at("dispatch").at("engines").at("dpi").at("veth") == "tcap-dpi0");
    CHECK(parsed.at("platform").at("sysfs_root") == "/sys");
}

void test_network_system_sysfs() {
    NullLogger logger;
    const auto root = std::filesystem::temp_directory_path() / "probe-framework-sysfs-test";
    std::error_code error_code;
    std::filesystem::remove_all(root, error_code);
    const auto interface_dir = root / "class" / "net" / "veth-test";
    std::filesystem::create_directories(interface_dir);

    write_text_file(interface_dir / "flags", "0x1003\n");
    write_text_file(interface_dir / "carrier", "1\n");
    write_text_file(interface_dir / "operstate", "up\n");
    write_text_file(interface_dir / "iflink", "0\n");

    std::string error;
    const auto network = probe::create_network_system(root.string(), logger, error);
    CHECK(network != nullptr);
    if (network) {
        const auto link = network->query_link("veth-test");
        CHECK(link.exists);
        CHECK(link.admin_up);
        CHECK(link.carrier);
        CHECK(link.operstate_up);
        CHECK(!link.peer_resolved);
        CHECK(network->interface_index("veth-test") == 0);
        CHECK(network->interface_index("lo") != 0);

        write_text_file(interface_dir / "flags", "0x1002\n");
        write_text_file(interface_dir / "carrier", "0\n");
        write_text_file(interface_dir / "operstate", "down\n");
        const auto down = network->query_link("veth-test");
        CHECK(down.exists);
        CHECK(!down.admin_up);
        CHECK(!down.carrier);
        CHECK(!down.operstate_up);

        const auto missing = network->query_link("no-such-interface");
        CHECK(!missing.exists);
    }

    std::filesystem::remove_all(root, error_code);
}

void test_rule_service() {
    NullLogger logger;
    FakeStore store;
    FakeFilter filter;
    probe::RuleService service(store, filter, logger, 3);

    probe::OpResult result = service.load_initial();
    CHECK(result.ok());
    CHECK(filter.replace_calls == 1);
    CHECK(filter.last_replaced_rule_count == 0);
    CHECK(store.list_calls == 1);

    probe::Rule normalized;
    CHECK(service.normalize({"any", "any", "any", "udp"}, normalized).ok());
    CHECK(normalized.proto == probe::kUdpProto);

    probe::RuleInput input{"10.0.0.0/8", "any", "443", "tcp"};
    probe::Rule created;
    result = service.add(input, created);
    CHECK(result.ok());
    CHECK(created.id == 1);
    CHECK(created.src_cidr == "10.0.0.0/8");
    CHECK(created.dst_port == 443);
    CHECK(created.proto == probe::kTcpProto);
    CHECK(store.insert_calls == 1);
    CHECK(filter.last_replaced_rule_count == 1);

    probe::RuleInput bad_proto{"any", "any", "any", "bad"};
    result = service.add(bad_proto, created);
    CHECK(!result.ok());
    CHECK(result.status == probe::OpStatus::kInvalidArgument);
    CHECK(filter.last_replaced_rule_count == 1);

    probe::RuleInput updated_input{"192.168.0.0/16", "any", "53", "udp"};
    probe::Rule updated;
    result = service.update(1, updated_input, updated);
    CHECK(result.ok());
    CHECK(updated.id == 1);
    CHECK(updated.src_cidr == "192.168.0.0/16");
    CHECK(updated.proto == probe::kUdpProto);
    CHECK(store.update_calls == 1);

    result = service.update(999, updated_input, updated);
    CHECK(!result.ok());
    CHECK(result.status == probe::OpStatus::kNotFound);

    std::vector<probe::Rule> listed;
    CHECK(service.list(listed).ok());
    CHECK(listed.size() == 1);

    store.insert_result =
        probe::OpResult::failure(probe::OpStatus::kStorageError, "insert failed");
    const int replace_before_failed_add = filter.replace_calls;
    result = service.add(input, created);
    CHECK(!result.ok());
    CHECK(result.status == probe::OpStatus::kStorageError);
    CHECK(filter.replace_calls == replace_before_failed_add);

    store.insert_result = probe::OpResult::success();
    CHECK(service.add(input, created).ok());
    CHECK(service.add(input, created).ok());
    result = service.add(input, created);
    CHECK(!result.ok());
    CHECK(result.status == probe::OpStatus::kLimitExceeded);

    std::size_t deleted = 0;
    result = service.remove({1, 2}, deleted);
    CHECK(result.ok());
    CHECK(deleted == 2);
    CHECK(store.delete_calls == 1);

    result = service.remove({}, deleted);
    CHECK(!result.ok());
    CHECK(result.status == probe::OpStatus::kInvalidArgument);

    CHECK(service.list(listed).ok());
    CHECK(listed.size() == 1);
}

void test_wire_helpers() {
    const std::uint8_t bytes16[] = {0x12, 0x34, 0x56, 0x78};
    CHECK(probe::wire::be16(bytes16) == 0x1234);
    CHECK(probe::wire::be16(bytes16 + 1) == 0x3456);  // 非对齐偏移

    const std::uint8_t bytes32[] = {0xde, 0xad, 0xbe, 0xef, 0x01};
    CHECK(probe::wire::be32(bytes32) == 0xDEADBEEFu);
    CHECK(probe::wire::be32(bytes32 + 1) == 0xADBEEF01u);  // 非对齐偏移
    CHECK(probe::wire::u8(bytes32) == 0xde);
}

void test_engine_names() {
    CHECK(std::string(probe::engine_name(probe::Engine::kSuricata)) == "suricata");
    probe::Engine engine = probe::Engine::kDpi;
    CHECK(probe::engine_from_name("zeek", engine));
    CHECK(engine == probe::Engine::kZeek);
    CHECK(!probe::engine_from_name("nope", engine));
    CHECK(std::string(probe::engine_state_name(probe::EngineState::kPeerDown)) == "peer_down");
}

}  // namespace

int main() {
    test_log_levels();
    test_cli();
    test_config_file();
    test_config_json_output();
    test_network_system_sysfs();
    test_rule_service();
    test_wire_helpers();
    test_engine_names();

    if (g_failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("framework tests passed\n");
    return 0;
}
