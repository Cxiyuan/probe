// connector 配置解析/校验/脱敏测试（--check-config 无副作用、密钥仅环境变量）。

#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "probe/connector/config.hpp"
#include "test_support.hpp"

namespace {

using nlohmann::json;
using probe::connector::CliOptions;
using probe::connector::ConnectorConfig;

json minimal_config(const std::string& dir) {
    json root;
    root["probe_id"] = "probe-test";
    root["inputs"]["zeek"]["socket"] = dir + "/zeek.sock";
    root["inputs"]["suricata"]["socket"] = dir + "/suricata.sock";
    root["kafka"]["mock"]["dir"] = dir + "/mock";
    root["kafka"]["mock"]["probe_file"] = dir + "/probe.status";
    root["control"]["state_file"] = dir + "/state.json";
    root["control"]["socket"] = dir + "/control.sock";
    root["health"]["port"] = 0;
    root["log"]["level"] = "error";
    return root;
}

std::string write_config(const std::string& path, const json& root) {
    const std::string text = root.dump(2);
    CT_CHECK_TRUE(connector_test::write_text_file(path, text));
    return text;
}

void test_check_config_ok_and_no_side_effects() {
    connector_test::TempDir dir;
    CT_CHECK_TRUE(dir.valid());
    const std::string path = dir.child("connector.json");
    write_config(path, minimal_config(dir.path()));

    std::string error;
    CT_CHECK_TRUE(probe::connector::check_config_file(path, error));
    CT_CHECK_TRUE(error.empty());
    // --check-config 不建目录、不写状态/套接字。
    CT_CHECK_FALSE(std::filesystem::exists(dir.child("mock")));
    CT_CHECK_FALSE(std::filesystem::exists(dir.child("state.json")));
    CT_CHECK_FALSE(std::filesystem::exists(dir.child("zeek.sock")));
}

void test_check_config_rejections() {
    connector_test::TempDir dir;
    const std::string path = dir.child("connector.json");
    std::string error;

    {
        json root = minimal_config(dir.path());
        root["kafka"]["security"]["sasl_password"] = "secret";
        write_config(path, root);
        CT_CHECK_FALSE(probe::connector::check_config_file(path, error));
        CT_CHECK_TRUE(error.find("sasl_password") != std::string::npos);
    }
    {
        json root = minimal_config(dir.path());
        root["unknown_key"] = true;
        write_config(path, root);
        CT_CHECK_FALSE(probe::connector::check_config_file(path, error));
        CT_CHECK_TRUE(error.find("unknown key") != std::string::npos);
    }
    {
        json root = minimal_config(dir.path());
        root["health"]["host"] = "0.0.0.0";
        write_config(path, root);
        CT_CHECK_FALSE(probe::connector::check_config_file(path, error));
        CT_CHECK_TRUE(error.find("loopback") != std::string::npos);
    }
    {
        json root = minimal_config(dir.path());
        root["kafka"]["mode"] = "real";
        write_config(path, root);
        CT_CHECK_FALSE(probe::connector::check_config_file(path, error));
        CT_CHECK_TRUE(error.find("mock") != std::string::npos);
    }
    {
        json root = minimal_config(dir.path());
        root["inputs"]["zeek"]["socket"] = "relative.sock";
        write_config(path, root);
        CT_CHECK_FALSE(probe::connector::check_config_file(path, error));
    }
}

void test_load_config_and_secret_redaction() {
    connector_test::TempDir dir;
    const std::string path = dir.child("connector.json");
    write_config(path, minimal_config(dir.path()));

    ::setenv("PROBE_KAFKA_SASL_USERNAME", "probe-user", 1);
    ::setenv("PROBE_KAFKA_SASL_PASSWORD", "env-secret-password", 1);

    std::string error;
    CT_CHECK_TRUE(probe::connector::check_config_file(path, error));

    CliOptions options;
    options.config_path = path;
    ConnectorConfig config;
    CT_CHECK_TRUE(probe::connector::load_config(options, config, error));
    CT_CHECK_EQ(config.probe_id, std::string("probe-test"));
    CT_CHECK_EQ(config.kafka.security.sasl_username, std::string("probe-user"));
    CT_CHECK_EQ(config.kafka.security.sasl_password, std::string("env-secret-password"));
    CT_CHECK_EQ(config.log_level, probe::LogLevel::kError);
    // 启动路径会创建运行时目录。
    CT_CHECK_TRUE(std::filesystem::is_directory(dir.child("mock")));

    std::string json_text;
    CT_CHECK_TRUE(probe::connector::config_to_json(config, json_text, error));
    CT_CHECK_TRUE(json_text.find("env-secret-password") == std::string::npos);
    CT_CHECK_TRUE(json_text.find("<redacted>") != std::string::npos);
    CT_CHECK_TRUE(json_text.find("probe-user") != std::string::npos);
    CT_CHECK_TRUE(json_text.find("probe-test") != std::string::npos);

    ::unsetenv("PROBE_KAFKA_SASL_USERNAME");
    ::unsetenv("PROBE_KAFKA_SASL_PASSWORD");
}

void test_config_to_json_never_leaks_password() {
    ConnectorConfig config;
    config.kafka.security.sasl_password = "top-secret";
    std::string out;
    std::string error;
    CT_CHECK_TRUE(probe::connector::config_to_json(config, out, error));
    CT_CHECK_TRUE(out.find("top-secret") == std::string::npos);
    CT_CHECK_TRUE(out.find("\"sasl_password\": \"<redacted>\"") != std::string::npos);
}

void test_cli_parsing() {
    auto parse = [](std::vector<std::string> args, CliOptions& options,
                    std::string& error) {
        std::vector<char*> argv;
        argv.reserve(args.size());
        for (std::string& value : args) {
            argv.push_back(const_cast<char*>(value.c_str()));
        }
        return probe::connector::parse_cli(static_cast<int>(argv.size()), argv.data(),
                                           options, error);
    };

    CliOptions options;
    std::string error;
    CT_CHECK_TRUE(parse({"probe-connector", "--help"}, options, error));
    CT_CHECK_TRUE(options.help);
    options = CliOptions{};
    CT_CHECK_TRUE(parse({"probe-connector", "--version"}, options, error));
    CT_CHECK_TRUE(options.version);
    options = CliOptions{};
    CT_CHECK_TRUE(parse({"probe-connector", "--config=/tmp/c.json", "--log-level", "debug"},
                        options, error));
    CT_CHECK_EQ(options.config_path, std::string("/tmp/c.json"));
    CT_CHECK_EQ(options.log_level, std::string("debug"));
    options = CliOptions{};
    CT_CHECK_TRUE(parse({"probe-connector", "--check-config", "/tmp/c.json"}, options, error));
    CT_CHECK_EQ(options.check_config_path, std::string("/tmp/c.json"));

    options = CliOptions{};
    CT_CHECK_FALSE(parse({"probe-connector", "--nope"}, options, error));
    options = CliOptions{};
    CT_CHECK_FALSE(parse({"probe-connector", "--config"}, options, error));
    options = CliOptions{};
    CT_CHECK_FALSE(parse({"probe-connector", "--log-level", "loud"}, options, error));
    options = CliOptions{};
    CT_CHECK_FALSE(parse({"probe-connector", "--help=1"}, options, error));
}

}  // namespace

int main() {
    test_check_config_ok_and_no_side_effects();
    test_check_config_rejections();
    test_load_config_and_secret_redaction();
    test_config_to_json_never_leaks_password();
    test_cli_parsing();
    return connector_test::finish("connector_config_test");
}
