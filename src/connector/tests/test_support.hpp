#pragma once

// connector 测试公共设施：断言、临时目录、文件读写与轮询。
// 仅测试使用，不进入 probe_connector 库。

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <unistd.h>

#include "probe/types.hpp"

namespace connector_test {

inline int failures = 0;

inline void report_failure(const char* file, int line, const std::string& message) {
    std::printf("FAIL %s:%d: %s\n", file, line, message.c_str());
    ++failures;
}

#define CT_CHECK_TRUE(expr)                                                       \
    do {                                                                          \
        if (!(expr)) {                                                            \
            ::connector_test::report_failure(__FILE__, __LINE__,                  \
                                             "expected true: " #expr);            \
        }                                                                         \
    } while (false)

#define CT_CHECK_FALSE(expr)                                                      \
    do {                                                                          \
        if ((expr)) {                                                             \
            ::connector_test::report_failure(__FILE__, __LINE__,                  \
                                             "expected false: " #expr);           \
        }                                                                         \
    } while (false)

#define CT_CHECK_EQ(actual, expected)                                             \
    do {                                                                          \
        const auto actual_value = (actual);                                       \
        const auto expected_value = (expected);                                   \
        if (!(actual_value == expected_value)) {                                  \
            ::connector_test::report_failure(                                     \
                __FILE__, __LINE__,                                               \
                std::string("expected " #actual " == " #expected));               \
        }                                                                         \
    } while (false)

inline int finish(const char* name) {
    if (failures == 0) {
        std::printf("PASS %s\n", name);
        return 0;
    }
    std::printf("FAILED %s (%d failure(s))\n", name, failures);
    return 1;
}

class NullLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string&) override {}
};

class TempDir {
public:
    TempDir() {
        std::string pattern = "/tmp/probe-connector-test-XXXXXX";
        std::vector<char> buffer(pattern.begin(), pattern.end());
        buffer.push_back('\0');
        const char* created = ::mkdtemp(buffer.data());
        if (created != nullptr) {
            path_ = created;
        }
    }

    ~TempDir() {
        if (!path_.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path_, ec);
        }
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    bool valid() const noexcept { return !path_.empty(); }
    const std::string& path() const noexcept { return path_; }
    std::string child(const std::string& name) const { return path_ + "/" + name; }

private:
    std::string path_;
};

inline bool write_text_file(const std::string& path, const std::string& content) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        return false;
    }
    output.write(content.data(), static_cast<std::streamsize>(content.size()));
    output.close();
    return static_cast<bool>(output);
}

inline std::string read_text_file(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return {};
    }
    std::string content((std::istreambuf_iterator<char>(input)),
                        std::istreambuf_iterator<char>());
    return content;
}

inline std::size_t count_lines(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    std::string line;
    std::size_t count = 0;
    while (std::getline(input, line)) {
        if (!line.empty()) {
            ++count;
        }
    }
    return count;
}

template <typename Predicate>
bool wait_until(Predicate predicate, std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return predicate();
}

}  // namespace connector_test
