#include "probe/connector/config.hpp"

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <string>
#include <system_error>
#include <utility>

#include <sys/un.h>

#include <nlohmann/json.hpp>

#include "logger.hpp"
#include "probe/connector/text.hpp"

namespace probe {
namespace connector {
namespace {

using nlohmann::json;
using internal::parse_log_level;

bool ensure_directory(const std::filesystem::path& directory, std::string& error) {
    if (directory.empty()) {
        return true;
    }
    std::error_code ec;
    if (!std::filesystem::exists(directory, ec)) {
        if (!std::filesystem::create_directories(directory, ec) || ec) {
            error = "cannot create directory " + directory.string() + ": " + ec.message();
            return false;
        }
        std::filesystem::permissions(directory,
                                     std::filesystem::perms::owner_all |
                                         std::filesystem::perms::group_read |
                                         std::filesystem::perms::group_exec |
                                         std::filesystem::perms::others_read |
                                         std::filesystem::perms::others_exec,
                                     std::filesystem::perm_options::replace, ec);
        if (ec) {
            error = "cannot set permissions on " + directory.string() + ": " + ec.message();
            return false;
        }
    }
    if (!std::filesystem::is_directory(directory, ec)) {
        error = "path is not a directory: " + directory.string();
        return false;
    }
    return true;
}

bool write_text_file(const std::filesystem::path& path, const std::string& content,
                     std::string& error) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        error = "cannot write file: " + path.string();
        return false;
    }
    output.write(content.data(), static_cast<std::streamsize>(content.size()));
    output.close();
    if (!output) {
        error = "failed writing file: " + path.string();
        return false;
    }
    return true;
}

bool only_keys(const json& object, std::initializer_list<const char*> allowed,
               const std::string& context, std::string& error) {
    for (auto it = object.begin(); it != object.end(); ++it) {
        bool found = false;
        for (const char* key : allowed) {
            if (it.key() == key) {
                found = true;
                break;
            }
        }
        if (!found) {
            error = context + ": unknown key \"" + it.key() + "\"";
            return false;
        }
    }
    return true;
}

bool get_string(const json& object, const char* key, std::string& out,
                const std::string& context, std::string& error) {
    if (!object.contains(key)) {
        return true;
    }
    const auto& value = object.at(key);
    if (!value.is_string()) {
        error = context + "." + key + " must be a string";
        return false;
    }
    out = value.get<std::string>();
    return true;
}

bool get_uint(const json& object, const char* key, std::uint64_t min_value,
              std::uint64_t max_value, std::uint64_t& out, const std::string& context,
              std::string& error) {
    if (!object.contains(key)) {
        return true;
    }
    const auto& value = object.at(key);
    std::uint64_t parsed = 0;
    if (value.is_number_unsigned()) {
        parsed = value.get<std::uint64_t>();
    } else if (value.is_number_integer()) {
        const auto signed_value = value.get<std::int64_t>();
        if (signed_value < 0) {
            error = context + "." + key + " must be a non-negative integer";
            return false;
        }
        parsed = static_cast<std::uint64_t>(signed_value);
    } else {
        error = context + "." + key + " must be an integer";
        return false;
    }
    if (parsed < min_value || parsed > max_value) {
        error = context + "." + key + " is out of range [" + std::to_string(min_value) + ", " +
                std::to_string(max_value) + "]";
        return false;
    }
    out = parsed;
    return true;
}

bool readable_ascii(const std::string& text, bool allow_space) {
    for (const char value : text) {
        const auto byte = static_cast<unsigned char>(value);
        if (byte < 0x20 || byte == 0x7f) {
            return false;
        }
        if (!allow_space && byte == 0x20) {
            return false;
        }
    }
    return true;
}

bool valid_unix_socket_path(const std::string& path) {
    sockaddr_un address{};
    return !path.empty() && path.front() == '/' &&
           path.size() < sizeof(address.sun_path) && readable_ascii(path, false);
}

bool valid_absolute_path(const std::string& path) {
    return !path.empty() && path.front() == '/' && readable_ascii(path, true);
}

bool apply_kafka_json(const json& section, KafkaConfig& kafka, std::string& error) {
    if (!only_keys(section, {"mode", "bootstrap_servers", "security", "mock"},
                   "config.kafka", error)) {
        return false;
    }
    if (!get_string(section, "mode", kafka.mode, "config.kafka", error) ||
        !get_string(section, "bootstrap_servers", kafka.bootstrap_servers, "config.kafka",
                    error)) {
        return false;
    }
    if (section.contains("security")) {
        const auto& security = section.at("security");
        if (!security.is_object()) {
            error = "config.kafka.security must be an object";
            return false;
        }
        if (!only_keys(security,
                       {"protocol", "sasl_username", "sasl_password", "tls_ca_file"},
                       "config.kafka.security", error)) {
            return false;
        }
        if (!get_string(security, "protocol", kafka.security.protocol, "config.kafka.security",
                        error) ||
            !get_string(security, "sasl_username", kafka.security.sasl_username,
                        "config.kafka.security", error) ||
            !get_string(security, "tls_ca_file", kafka.security.tls_ca_file,
                        "config.kafka.security", error)) {
            return false;
        }
        if (security.contains("sasl_password")) {
            const auto& value = security.at("sasl_password");
            if (!value.is_string() || !value.get<std::string>().empty()) {
                error = "config.kafka.security.sasl_password must not be stored in the config "
                        "file; inject PROBE_KAFKA_SASL_PASSWORD instead";
                return false;
            }
            kafka.security.sasl_password.clear();
        }
    }
    if (section.contains("mock")) {
        const auto& mock = section.at("mock");
        if (!mock.is_object()) {
            error = "config.kafka.mock must be an object";
            return false;
        }
        if (!only_keys(mock, {"dir", "partitions", "probe_file"}, "config.kafka.mock", error)) {
            return false;
        }
        if (!get_string(mock, "dir", kafka.mock.dir, "config.kafka.mock", error) ||
            !get_string(mock, "probe_file", kafka.mock.probe_file, "config.kafka.mock", error)) {
            return false;
        }
        std::uint64_t partitions = kafka.mock.partitions;
        if (!get_uint(mock, "partitions", 1, 1024, partitions, "config.kafka.mock", error)) {
            return false;
        }
        kafka.mock.partitions = static_cast<std::uint32_t>(partitions);
    }
    return true;
}

bool apply_json(const json& root, ConnectorConfig& config, std::string& error) {
    if (!root.is_object()) {
        error = "config root must be a JSON object";
        return false;
    }
    if (!only_keys(root,
                   {"probe_id", "log", "inputs", "queue", "kafka", "retry", "control", "probe",
                    "health", "shutdown"},
                   "config", error)) {
        return false;
    }
    if (!get_string(root, "probe_id", config.probe_id, "config", error)) {
        return false;
    }

    if (root.contains("inputs")) {
        const auto& inputs = root.at("inputs");
        if (!inputs.is_object()) {
            error = "config.inputs must be an object";
            return false;
        }
        if (!only_keys(inputs, {"zeek", "suricata"}, "config.inputs", error)) {
            return false;
        }
        if (inputs.contains("zeek")) {
            const auto& zeek = inputs.at("zeek");
            if (!zeek.is_object()) {
                error = "config.inputs.zeek must be an object";
                return false;
            }
            if (!only_keys(zeek, {"socket", "ack_every_frames", "ack_interval_ms"},
                           "config.inputs.zeek", error)) {
                return false;
            }
            if (!get_string(zeek, "socket", config.zeek.socket_path, "config.inputs.zeek",
                            error)) {
                return false;
            }
            std::uint64_t ack_frames = config.zeek.ack_every_frames;
            if (!get_uint(zeek, "ack_every_frames", 0, 100000, ack_frames, "config.inputs.zeek",
                          error)) {
                return false;
            }
            config.zeek.ack_every_frames = static_cast<std::uint32_t>(ack_frames);
            std::uint64_t ack_interval = config.zeek.ack_interval_ms;
            if (!get_uint(zeek, "ack_interval_ms", 0, 3600000, ack_interval,
                          "config.inputs.zeek", error)) {
                return false;
            }
            config.zeek.ack_interval_ms = static_cast<std::uint32_t>(ack_interval);
        }
        if (inputs.contains("suricata")) {
            const auto& suricata = inputs.at("suricata");
            if (!suricata.is_object()) {
                error = "config.inputs.suricata must be an object";
                return false;
            }
            if (!only_keys(suricata, {"socket", "max_line_bytes"}, "config.inputs.suricata",
                           error)) {
                return false;
            }
            if (!get_string(suricata, "socket", config.suricata.socket_path,
                            "config.inputs.suricata", error)) {
                return false;
            }
            std::uint64_t max_line = config.suricata.max_line_bytes;
            if (!get_uint(suricata, "max_line_bytes", 1024,
                          std::uint64_t{4} * 1024 * 1024, max_line,
                          "config.inputs.suricata", error)) {
                return false;
            }
            config.suricata.max_line_bytes = static_cast<std::uint32_t>(max_line);
        }
    }

    if (root.contains("queue")) {
        const auto& queue = root.at("queue");
        if (!queue.is_object()) {
            error = "config.queue must be an object";
            return false;
        }
        if (!only_keys(queue, {"capacity"}, "config.queue", error)) {
            return false;
        }
        std::uint64_t capacity = config.queue.capacity;
        if (!get_uint(queue, "capacity", 1, 1000000, capacity, "config.queue", error)) {
            return false;
        }
        config.queue.capacity = static_cast<std::uint32_t>(capacity);
    }

    if (root.contains("kafka")) {
        if (!root.at("kafka").is_object()) {
            error = "config.kafka must be an object";
            return false;
        }
        if (!apply_kafka_json(root.at("kafka"), config.kafka, error)) {
            return false;
        }
    }

    if (root.contains("retry")) {
        const auto& retry = root.at("retry");
        if (!retry.is_object()) {
            error = "config.retry must be an object";
            return false;
        }
        if (!only_keys(retry, {"max_attempts", "initial_backoff_ms", "max_backoff_ms"},
                       "config.retry", error)) {
            return false;
        }
        std::uint64_t attempts = config.retry.max_attempts;
        if (!get_uint(retry, "max_attempts", 1, 10, attempts, "config.retry", error)) {
            return false;
        }
        config.retry.max_attempts = static_cast<std::uint32_t>(attempts);
        std::uint64_t initial = config.retry.initial_backoff_ms;
        if (!get_uint(retry, "initial_backoff_ms", 1, 60000, initial, "config.retry", error)) {
            return false;
        }
        config.retry.initial_backoff_ms = static_cast<std::uint32_t>(initial);
        std::uint64_t maximum = config.retry.max_backoff_ms;
        if (!get_uint(retry, "max_backoff_ms", 1, 60000, maximum, "config.retry", error)) {
            return false;
        }
        config.retry.max_backoff_ms = static_cast<std::uint32_t>(maximum);
    }

    if (root.contains("control")) {
        const auto& control = root.at("control");
        if (!control.is_object()) {
            error = "config.control must be an object";
            return false;
        }
        if (!only_keys(control, {"state_file", "socket", "heartbeat_ms"}, "config.control",
                       error)) {
            return false;
        }
        if (!get_string(control, "state_file", config.control.state_file, "config.control",
                        error) ||
            !get_string(control, "socket", config.control.control_socket, "config.control",
                        error)) {
            return false;
        }
        std::uint64_t heartbeat = config.control.heartbeat_ms;
        if (!get_uint(control, "heartbeat_ms", 100, 60000, heartbeat, "config.control",
                      error)) {
            return false;
        }
        config.control.heartbeat_ms = static_cast<std::uint32_t>(heartbeat);
    }

    if (root.contains("probe")) {
        const auto& probe_section = root.at("probe");
        if (!probe_section.is_object()) {
            error = "config.probe must be an object";
            return false;
        }
        if (!only_keys(probe_section,
                       {"interval_ms", "failure_threshold", "failure_window_ms",
                        "recovery_successes", "recovery_stable_ms"},
                       "config.probe", error)) {
            return false;
        }
        std::uint64_t interval = config.probe.interval_ms;
        if (!get_uint(probe_section, "interval_ms", 50, 60000, interval, "config.probe",
                      error)) {
            return false;
        }
        config.probe.interval_ms = static_cast<std::uint32_t>(interval);
        std::uint64_t threshold = config.probe.failure_threshold;
        if (!get_uint(probe_section, "failure_threshold", 1, 100, threshold, "config.probe",
                      error)) {
            return false;
        }
        config.probe.failure_threshold = static_cast<std::uint32_t>(threshold);
        std::uint64_t window = config.probe.failure_window_ms;
        if (!get_uint(probe_section, "failure_window_ms", 100, 3600000, window, "config.probe",
                      error)) {
            return false;
        }
        config.probe.failure_window_ms = static_cast<std::uint32_t>(window);
        std::uint64_t successes = config.probe.recovery_successes;
        if (!get_uint(probe_section, "recovery_successes", 1, 100, successes, "config.probe",
                      error)) {
            return false;
        }
        config.probe.recovery_successes = static_cast<std::uint32_t>(successes);
        std::uint64_t stable = config.probe.recovery_stable_ms;
        if (!get_uint(probe_section, "recovery_stable_ms", 0, 3600000, stable, "config.probe",
                      error)) {
            return false;
        }
        config.probe.recovery_stable_ms = static_cast<std::uint32_t>(stable);
    }

    if (root.contains("health")) {
        const auto& health = root.at("health");
        if (!health.is_object()) {
            error = "config.health must be an object";
            return false;
        }
        if (!only_keys(health, {"host", "port"}, "config.health", error)) {
            return false;
        }
        if (!get_string(health, "host", config.health.host, "config.health", error)) {
            return false;
        }
        std::uint64_t port = config.health.port;
        if (!get_uint(health, "port", 0, 65535, port, "config.health", error)) {
            return false;
        }
        config.health.port = static_cast<std::uint16_t>(port);
    }

    if (root.contains("shutdown")) {
        const auto& shutdown = root.at("shutdown");
        if (!shutdown.is_object()) {
            error = "config.shutdown must be an object";
            return false;
        }
        if (!only_keys(shutdown, {"drain_timeout_ms"}, "config.shutdown", error)) {
            return false;
        }
        std::uint64_t drain = config.shutdown.drain_timeout_ms;
        if (!get_uint(shutdown, "drain_timeout_ms", 0, 600000, drain, "config.shutdown",
                      error)) {
            return false;
        }
        config.shutdown.drain_timeout_ms = static_cast<std::uint32_t>(drain);
    }

    if (root.contains("log")) {
        const auto& log = root.at("log");
        if (!log.is_object()) {
            error = "config.log must be an object";
            return false;
        }
        if (!only_keys(log, {"level"}, "config.log", error)) {
            return false;
        }
        std::string level;
        if (log.contains("level")) {
            if (!get_string(log, "level", level, "config.log", error)) {
                return false;
            }
            LogLevel parsed = LogLevel::kInfo;
            if (!parse_log_level(level, parsed)) {
                error = "config.log.level: unknown level \"" + level + "\"";
                return false;
            }
            config.log_level = parsed;
        }
    }
    return true;
}

void apply_environment(ConnectorConfig& config) {
    const char* username = std::getenv("PROBE_KAFKA_SASL_USERNAME");
    if (username != nullptr && username[0] != '\0') {
        config.kafka.security.sasl_username = username;
    }
    const char* password = std::getenv("PROBE_KAFKA_SASL_PASSWORD");
    if (password != nullptr && password[0] != '\0') {
        config.kafka.security.sasl_password = password;
    }
}

bool validate_config(const ConnectorConfig& config, std::string& error) {
    if (!valid_identifier(config.probe_id, 64)) {
        error = "probe_id must be 1..64 chars of [A-Za-z0-9._-]";
        return false;
    }
    if (!valid_unix_socket_path(config.zeek.socket_path)) {
        error = "inputs.zeek.socket must be an absolute unix socket path";
        return false;
    }
    if (!valid_unix_socket_path(config.suricata.socket_path)) {
        error = "inputs.suricata.socket must be an absolute unix socket path";
        return false;
    }
    if (!valid_unix_socket_path(config.control.control_socket)) {
        error = "control.socket must be an absolute unix socket path";
        return false;
    }
    if (config.zeek.socket_path == config.suricata.socket_path ||
        config.zeek.socket_path == config.control.control_socket ||
        config.suricata.socket_path == config.control.control_socket) {
        error = "input/control unix socket paths must be distinct";
        return false;
    }
    if (config.zeek.ack_every_frames > 100000 || config.zeek.ack_interval_ms > 3600000) {
        error = "inputs.zeek ack settings are out of range";
        return false;
    }
    if (config.suricata.max_line_bytes < 1024 ||
        config.suricata.max_line_bytes > 4 * 1024 * 1024) {
        error = "inputs.suricata.max_line_bytes is out of range [1024, 4194304]";
        return false;
    }
    if (config.queue.capacity == 0 || config.queue.capacity > 1000000) {
        error = "queue.capacity is out of range [1, 1000000]";
        return false;
    }
    if (config.kafka.mode != "mock") {
        error = "kafka.mode must be \"mock\": v1 does not connect to a real Kafka cluster";
        return false;
    }
    if (!readable_ascii(config.kafka.bootstrap_servers, false)) {
        error = "kafka.bootstrap_servers must be printable ASCII";
        return false;
    }
    if (config.kafka.security.protocol != "SASL_SSL" &&
        config.kafka.security.protocol != "MTLS") {
        error = "kafka.security.protocol must be SASL_SSL or MTLS";
        return false;
    }
    if (!config.kafka.security.sasl_username.empty() &&
        (config.kafka.security.sasl_username.size() > 256 ||
         !readable_ascii(config.kafka.security.sasl_username, true))) {
        error = "kafka.security.sasl_username must be 0..256 printable ASCII chars";
        return false;
    }
    if (!config.kafka.security.sasl_password.empty() &&
        (config.kafka.security.sasl_password.size() > 512 ||
         !readable_ascii(config.kafka.security.sasl_password, true))) {
        error = "kafka.security.sasl_password must be 1..512 printable ASCII chars";
        return false;
    }
    if (!config.kafka.security.tls_ca_file.empty() &&
        !valid_absolute_path(config.kafka.security.tls_ca_file)) {
        error = "kafka.security.tls_ca_file must be an absolute path";
        return false;
    }
    if (!valid_absolute_path(config.kafka.mock.dir)) {
        error = "kafka.mock.dir must be an absolute path";
        return false;
    }
    if (config.kafka.mock.partitions == 0 || config.kafka.mock.partitions > 1024) {
        error = "kafka.mock.partitions is out of range [1, 1024]";
        return false;
    }
    if (!valid_absolute_path(config.kafka.mock.probe_file)) {
        error = "kafka.mock.probe_file must be an absolute path";
        return false;
    }
    if (config.retry.max_attempts == 0 || config.retry.max_attempts > 10) {
        error = "retry.max_attempts is out of range [1, 10]";
        return false;
    }
    if (config.retry.initial_backoff_ms == 0 || config.retry.initial_backoff_ms > 60000 ||
        config.retry.max_backoff_ms == 0 || config.retry.max_backoff_ms > 60000 ||
        config.retry.initial_backoff_ms > config.retry.max_backoff_ms) {
        error = "retry backoff settings are out of range";
        return false;
    }
    if (!valid_absolute_path(config.control.state_file)) {
        error = "control.state_file must be an absolute path";
        return false;
    }
    if (config.control.state_file == config.control.control_socket ||
        config.control.state_file == config.zeek.socket_path ||
        config.control.state_file == config.suricata.socket_path) {
        error = "control.state_file must differ from socket paths";
        return false;
    }
    if (config.control.heartbeat_ms < 100 || config.control.heartbeat_ms > 60000) {
        error = "control.heartbeat_ms is out of range [100, 60000]";
        return false;
    }
    if (config.probe.interval_ms < 50 || config.probe.interval_ms > 60000) {
        error = "probe.interval_ms is out of range [50, 60000]";
        return false;
    }
    if (config.probe.failure_threshold == 0 || config.probe.failure_threshold > 100) {
        error = "probe.failure_threshold is out of range [1, 100]";
        return false;
    }
    if (config.probe.failure_window_ms < 100 || config.probe.failure_window_ms > 3600000) {
        error = "probe.failure_window_ms is out of range [100, 3600000]";
        return false;
    }
    if (config.probe.recovery_successes == 0 || config.probe.recovery_successes > 100) {
        error = "probe.recovery_successes is out of range [1, 100]";
        return false;
    }
    if (config.probe.recovery_stable_ms > 3600000) {
        error = "probe.recovery_stable_ms is out of range [0, 3600000]";
        return false;
    }
    if (config.health.host != "127.0.0.1") {
        error = "health.host must be 127.0.0.1: the health endpoint only listens on loopback";
        return false;
    }
    if (config.shutdown.drain_timeout_ms > 600000) {
        error = "shutdown.drain_timeout_ms is out of range [0, 600000]";
        return false;
    }
    return true;
}

bool ensure_runtime_directories(const ConnectorConfig& config, std::string& error) {
    const std::string paths[] = {config.zeek.socket_path, config.suricata.socket_path,
                                 config.control.control_socket, config.control.state_file};
    for (const std::string& path : paths) {
        if (!ensure_directory(std::filesystem::path(path).parent_path(), error)) {
            return false;
        }
    }
    if (!ensure_directory(config.kafka.mock.dir, error)) {
        return false;
    }
    return true;
}

}  // namespace

bool parse_cli(int argc, char** argv, CliOptions& options, std::string& error) {
    for (int i = 1; i < argc; ++i) {
        std::string option = argv[i];
        std::string inline_value;
        bool has_inline_value = false;
        if (option.rfind("--", 0) == 0) {
            const auto equals = option.find('=');
            if (equals != std::string::npos) {
                inline_value = option.substr(equals + 1);
                option.resize(equals);
                has_inline_value = true;
            }
        }
        auto take_value = [&](std::string& out) -> bool {
            if (has_inline_value) {
                out = inline_value;
            } else {
                if (i + 1 >= argc) {
                    error = "option " + option + " requires a value";
                    return false;
                }
                out = argv[++i];
            }
            if (out.empty()) {
                error = "option " + option + " requires a non-empty value";
                return false;
            }
            return true;
        };
        auto reject_value = [&]() -> bool {
            if (has_inline_value) {
                error = "option " + option + " does not take a value";
                return false;
            }
            return true;
        };

        if (option == "--help" || option == "-h") {
            if (!reject_value()) {
                return false;
            }
            options.help = true;
        } else if (option == "--version") {
            if (!reject_value()) {
                return false;
            }
            options.version = true;
        } else if (option == "--print-config") {
            if (!reject_value()) {
                return false;
            }
            options.print_config = true;
        } else if (option == "--config") {
            if (!take_value(options.config_path)) {
                return false;
            }
        } else if (option == "--check-config") {
            if (!take_value(options.check_config_path)) {
                return false;
            }
        } else if (option == "--log-level") {
            if (!take_value(options.log_level)) {
                return false;
            }
            LogLevel level = LogLevel::kInfo;
            if (!parse_log_level(options.log_level, level)) {
                error = "--log-level: unknown level \"" + options.log_level + "\"";
                return false;
            }
        } else {
            error = "unknown option: " + option;
            return false;
        }
    }
    return true;
}

bool load_config(const CliOptions& options, ConnectorConfig& config, std::string& error) {
    config = ConnectorConfig{};
    const bool explicit_config = !options.config_path.empty();
    const std::string config_path =
        explicit_config ? options.config_path : std::string(kDefaultConfigPath);
    if (config_path.empty()) {
        error = "config path must not be empty";
        return false;
    }
    const std::filesystem::path path(config_path);
    if (!ensure_directory(path.parent_path(), error)) {
        return false;
    }
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec) {
        error = "cannot stat config file " + config_path + ": " + ec.message();
        return false;
    }
    if (exists) {
        std::ifstream input(path);
        if (!input) {
            error = "cannot open config file: " + config_path;
            return false;
        }
        json root;
        try {
            input >> root;
        } catch (const std::exception& ex) {
            error = "config parse error: " + std::string(ex.what());
            return false;
        }
        if (!apply_json(root, config, error)) {
            return false;
        }
    } else if (explicit_config) {
        error = "config file not found: " + config_path;
        return false;
    } else {
        std::string generated;
        if (!config_to_json(config, generated, error)) {
            return false;
        }
        if (!write_text_file(path, generated, error)) {
            return false;
        }
    }
    if (!options.log_level.empty()) {
        LogLevel level = LogLevel::kInfo;
        if (!parse_log_level(options.log_level, level)) {
            error = "invalid log level: " + options.log_level;
            return false;
        }
        config.log_level = level;
    }
    apply_environment(config);
    if (!validate_config(config, error)) {
        return false;
    }
    return ensure_runtime_directories(config, error);
}

bool check_config_file(const std::string& path, std::string& error) {
    if (path.empty()) {
        error = "config path must not be empty";
        return false;
    }
    std::ifstream input(path);
    if (!input) {
        error = "cannot open config file: " + path;
        return false;
    }
    json root;
    try {
        input >> root;
    } catch (const std::exception& ex) {
        error = "config parse error in " + path + ": " + std::string(ex.what());
        return false;
    }
    ConnectorConfig config;
    std::string detail;
    if (!apply_json(root, config, detail)) {
        error = path + ": " + detail;
        return false;
    }
    apply_environment(config);
    if (!validate_config(config, detail)) {
        error = path + ": " + detail;
        return false;
    }
    return true;
}

std::string usage_text() {
    return
        "Usage: probe-connector [options]\n"
        "\n"
        "Options:\n"
        "  --config <path>        JSON config file (default: /xbits/etc/connector.json)\n"
        "  --check-config <path>  Validate a config file (incl. secret env) and exit\n"
        "                         (no directories/files created)\n"
        "  --print-config         Print effective configuration as JSON and exit\n"
        "                         (secrets are redacted; output is not loadable)\n"
        "  --log-level <level>    trace|debug|info|warn|error (default: info)\n"
        "  --version              Print version and exit\n"
        "  -h, --help             Show this help and exit\n"
        "\n"
        "Environment:\n"
        "  PROBE_KAFKA_SASL_USERNAME  Kafka SASL username override\n"
        "  PROBE_KAFKA_SASL_PASSWORD  Kafka SASL password (never stored in config files)\n"
        "\n"
        "Runs as the configured service user (owner=ops); root is not required.\n";
}

bool config_to_json(const ConnectorConfig& config, std::string& out, std::string& error) {
    try {
        json root;
        root["probe_id"] = config.probe_id;
        root["log"]["level"] = log_level_name(config.log_level);
        root["inputs"]["zeek"]["socket"] = config.zeek.socket_path;
        root["inputs"]["zeek"]["ack_every_frames"] = config.zeek.ack_every_frames;
        root["inputs"]["zeek"]["ack_interval_ms"] = config.zeek.ack_interval_ms;
        root["inputs"]["suricata"]["socket"] = config.suricata.socket_path;
        root["inputs"]["suricata"]["max_line_bytes"] = config.suricata.max_line_bytes;
        root["queue"]["capacity"] = config.queue.capacity;
        root["kafka"]["mode"] = config.kafka.mode;
        root["kafka"]["bootstrap_servers"] = config.kafka.bootstrap_servers;
        root["kafka"]["security"]["protocol"] = config.kafka.security.protocol;
        root["kafka"]["security"]["sasl_username"] = config.kafka.security.sasl_username;
        if (!config.kafka.security.sasl_password.empty()) {
            root["kafka"]["security"]["sasl_password"] = "<redacted>";
        }
        root["kafka"]["security"]["tls_ca_file"] = config.kafka.security.tls_ca_file;
        root["kafka"]["mock"]["dir"] = config.kafka.mock.dir;
        root["kafka"]["mock"]["partitions"] = config.kafka.mock.partitions;
        root["kafka"]["mock"]["probe_file"] = config.kafka.mock.probe_file;
        root["retry"]["max_attempts"] = config.retry.max_attempts;
        root["retry"]["initial_backoff_ms"] = config.retry.initial_backoff_ms;
        root["retry"]["max_backoff_ms"] = config.retry.max_backoff_ms;
        root["control"]["state_file"] = config.control.state_file;
        root["control"]["socket"] = config.control.control_socket;
        root["control"]["heartbeat_ms"] = config.control.heartbeat_ms;
        root["probe"]["interval_ms"] = config.probe.interval_ms;
        root["probe"]["failure_threshold"] = config.probe.failure_threshold;
        root["probe"]["failure_window_ms"] = config.probe.failure_window_ms;
        root["probe"]["recovery_successes"] = config.probe.recovery_successes;
        root["probe"]["recovery_stable_ms"] = config.probe.recovery_stable_ms;
        root["health"]["host"] = config.health.host;
        root["health"]["port"] = config.health.port;
        root["shutdown"]["drain_timeout_ms"] = config.shutdown.drain_timeout_ms;
        out = root.dump(2);
        out.push_back('\n');
        return true;
    } catch (const std::exception& ex) {
        error = std::string("failed to serialize config: ") + ex.what();
        return false;
    }
}

}  // namespace connector
}  // namespace probe
