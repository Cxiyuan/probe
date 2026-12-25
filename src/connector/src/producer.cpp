#include "probe/connector/producer.hpp"

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <string>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "probe/connector/time_util.hpp"

namespace probe {
namespace connector {
namespace {

constexpr const char* kZeekTopicPath = "probe.zeek.v1";
constexpr const char* kSuricataTopicPath = "probe.suricata.alert.v1";

std::uint32_t fnv1a(const std::string& text) noexcept {
    std::uint32_t hash = 2166136261U;
    for (const char value : text) {
        hash ^= static_cast<std::uint32_t>(static_cast<unsigned char>(value));
        hash *= 16777619U;
    }
    return hash;
}

std::string trim_and_lower(std::string text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = text.find_last_not_of(" \t\r\n");
    text = text.substr(first, last - first + 1);
    for (char& value : text) {
        if (value >= 'A' && value <= 'Z') {
            value = static_cast<char>(value - 'A' + 'a');
        }
    }
    return text;
}

bool known_topic(const std::string& topic) {
    return topic == kZeekTopicPath || topic == kSuricataTopicPath;
}

}  // namespace

MemoryKafkaProducer::MemoryKafkaProducer(std::uint32_t partitions)
    : partitions_(partitions == 0 ? 1 : partitions) {}

void MemoryKafkaProducer::set_available(bool available) {
    std::lock_guard<std::mutex> lock(mutex_);
    available_ = available;
}

void MemoryKafkaProducer::fail_next(std::uint32_t n) {
    std::lock_guard<std::mutex> lock(mutex_);
    failures_left_ = n;
}

PublishOutcome MemoryKafkaProducer::publish(const std::string& topic, const std::string& key,
                                            const std::string& value) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!available_) {
        return PublishOutcome{false, "mock kafka unavailable"};
    }
    if (failures_left_ > 0) {
        --failures_left_;
        return PublishOutcome{false, "mock kafka injected failure"};
    }
    Record record;
    record.topic = topic;
    record.key = key;
    record.value = value;
    std::uint32_t partition = 0;
    if (key.empty()) {
        partition = round_robin_[topic]++ % partitions_;
    } else {
        partition = fnv1a(key) % partitions_;
    }
    record.partition = partition;
    record.offset = offsets_[topic]++;
    records_.push_back(std::move(record));
    return PublishOutcome{true, {}};
}

std::vector<MemoryKafkaProducer::Record> MemoryKafkaProducer::records() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return records_;
}

std::size_t MemoryKafkaProducer::record_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return records_.size();
}

NdjsonKafkaProducer::NdjsonKafkaProducer(const MockKafkaConfig& config, std::string& error)
    : config_(config) {
    std::error_code ec;
    if (!std::filesystem::exists(config_.dir, ec)) {
        if (!std::filesystem::create_directories(config_.dir, ec) || ec) {
            error = "cannot create mock kafka directory " + config_.dir + ": " + ec.message();
            return;
        }
        std::filesystem::permissions(config_.dir, std::filesystem::perms::owner_all |
                                                      std::filesystem::perms::group_read |
                                                      std::filesystem::perms::group_exec,
                                     std::filesystem::perm_options::replace, ec);
    }
    if (!std::filesystem::is_directory(config_.dir, ec)) {
        error = "mock kafka path is not a directory: " + config_.dir;
        return;
    }
    if (::access(config_.dir.c_str(), W_OK | X_OK) != 0) {
        error = "mock kafka directory is not writable: " + config_.dir + ": " +
                std::strerror(errno);
    }
}

NdjsonKafkaProducer::~NdjsonKafkaProducer() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& entry : fds_) {
        if (entry.second >= 0) {
            ::close(entry.second);
        }
    }
    fds_.clear();
}

int NdjsonKafkaProducer::open_topic_locked(const std::string& topic, std::string& error) {
    const auto found = fds_.find(topic);
    if (found != fds_.end()) {
        return found->second;
    }
    if (!known_topic(topic)) {
        error = "refusing to write unknown topic " + topic;
        return -1;
    }
    const std::string path = config_.dir + "/" + topic + ".ndjson";
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    if (fd < 0) {
        error = "cannot open mock kafka sink " + path + ": " + std::strerror(errno);
        return -1;
    }
    (void)::fchmod(fd, 0640);
    fds_[topic] = fd;
    return fd;
}

std::uint32_t NdjsonKafkaProducer::choose_partition_locked(const std::string& topic,
                                                           const std::string& key) {
    const std::uint32_t partitions = config_.partitions == 0 ? 1 : config_.partitions;
    if (!key.empty()) {
        return fnv1a(key) % partitions;
    }
    return round_robin_[topic]++ % partitions;
}

PublishOutcome NdjsonKafkaProducer::publish(const std::string& topic, const std::string& key,
                                            const std::string& value) {
    nlohmann::json parsed = nlohmann::json::parse(value.begin(), value.end(), nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object()) {
        return PublishOutcome{false, "mock kafka rejected non-object value"};
    }
    std::lock_guard<std::mutex> lock(mutex_);
    std::string error;
    const int fd = open_topic_locked(topic, error);
    if (fd < 0) {
        return PublishOutcome{false, error};
    }
    const std::uint32_t partition = choose_partition_locked(topic, key);
    const std::string offset_key = topic + "#" + std::to_string(partition);
    const std::uint64_t offset = offsets_[offset_key]++;

    nlohmann::json wrapper;
    wrapper["topic"] = topic;
    wrapper["partition"] = partition;
    wrapper["offset"] = offset;
    wrapper["key"] = key.empty() ? nlohmann::json(nullptr) : nlohmann::json(key);
    // Kafka record timestamp（投递时刻），不是 envelope.observed_at（来源记录时间）。
    wrapper["timestamp_ms"] = system_now_ms();
    wrapper["value"] = std::move(parsed);
    const std::string line = wrapper.dump() + "\n";

    std::size_t written = 0;
    while (written < line.size()) {
        const ssize_t result =
            ::write(fd, line.data() + written, line.size() - written);
        if (result > 0) {
            written += static_cast<std::size_t>(result);
            continue;
        }
        if (result < 0 && errno == EINTR) {
            continue;
        }
        return PublishOutcome{false, "mock kafka sink write failed: " +
                                         std::string(std::strerror(errno))};
    }
    return PublishOutcome{true, {}};
}

bool StaticKafkaProbe::probe(std::string& error) {
    if (available_) {
        error.clear();
        return true;
    }
    error = "mock kafka marked unavailable";
    return false;
}

bool FileKafkaProbe::probe(std::string& error) {
    const int fd = ::open(path_.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            error.clear();
            return true;
        }
        error = "cannot read mock kafka probe file " + path_ + ": " + std::strerror(errno);
        return false;
    }
    char buffer[64] = {};
    const ssize_t count = ::read(fd, buffer, sizeof(buffer) - 1);
    const int read_errno = errno;
    ::close(fd);
    if (count < 0) {
        error = "cannot read mock kafka probe file " + path_ + ": " +
                std::strerror(read_errno);
        return false;
    }
    const std::string state = trim_and_lower(std::string(buffer, static_cast<std::size_t>(count)));
    if (state == "down" || state == "unavailable" || state == "fail" || state == "false" ||
        state == "c") {
        error = "mock kafka unreachable (probe file " + path_ + ")";
        return false;
    }
    error.clear();
    return true;
}

std::unique_ptr<IKafkaProducer> create_mock_kafka_producer(const KafkaConfig& config,
                                                           std::string& error) {
    if (config.mode != "mock") {
        error = "only kafka.mode=mock is implemented in v1";
        return nullptr;
    }
    auto producer = std::make_unique<NdjsonKafkaProducer>(config.mock, error);
    if (!error.empty()) {
        return nullptr;
    }
    return producer;
}

std::unique_ptr<IKafkaProbe> create_mock_kafka_probe(const KafkaConfig& config,
                                                     std::string& error) {
    if (config.mode != "mock") {
        error = "only kafka.mode=mock is implemented in v1";
        return nullptr;
    }
    if (config.mock.probe_file.empty()) {
        error = "kafka.mock.probe_file must not be empty";
        return nullptr;
    }
    return std::make_unique<FileKafkaProbe>(config.mock.probe_file);
}

}  // namespace connector
}  // namespace probe
