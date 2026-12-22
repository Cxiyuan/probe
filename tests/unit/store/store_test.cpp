// store 模块单元测试（验收点见 docs/interfaces/04-module-split.md 4.2）。
// 临时库只建在当前工作目录（ctest 运行在 build/ 下）的子目录里，退出前清理。

#include <sqlite3.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "probe/rule.hpp"
#include "probe/store.hpp"
#include "probe/types.hpp"

namespace {

int g_failures = 0;

void report_failure(const char* file, int line, const std::string& message) {
    std::printf("FAIL %s:%d: %s\n", file, line, message.c_str());
    ++g_failures;
}

#define CHECK_TRUE(expr)                                                        \
    do {                                                                        \
        if (!(expr)) {                                                          \
            report_failure(__FILE__, __LINE__, "expected true: " #expr);        \
        }                                                                       \
    } while (false)

#define CHECK_FALSE(expr)                                                       \
    do {                                                                        \
        if ((expr)) {                                                           \
            report_failure(__FILE__, __LINE__, "expected false: " #expr);       \
        }                                                                       \
    } while (false)

#define CHECK_EQ(actual, expected)                                              \
    do {                                                                        \
        const auto actual_value = (actual);                                     \
        const auto expected_value = (expected);                                 \
        if (!(actual_value == expected_value)) {                                \
            report_failure(__FILE__, __LINE__,                                  \
                           std::string("expected ") + #actual + " == " + #expected); \
        }                                                                       \
    } while (false)

class NullLogger final : public probe::ILogger {
public:
    void log(probe::LogLevel, const std::string&) override {}
};

const char* kWorkDir = "store_unit_test_workdir";

std::string work_path(const std::string& name) {
    return std::string(kWorkDir) + "/" + name;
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

bool looks_like_iso8601_ms(const std::string& text) {
    if (text.size() != 24) {
        return false;
    }
    if (text[10] != 'T' || text[19] != '.' || text[23] != 'Z') {
        return false;
    }
    for (std::size_t index = 0; index < text.size(); ++index) {
        if (index == 4 || index == 7 || index == 10 || index == 13 || index == 16 || index == 19 ||
            index == 23) {
            continue;
        }
        if (text[index] < '0' || text[index] > '9') {
            return false;
        }
    }
    return true;
}

std::unique_ptr<probe::IStore> open_store(const std::string& path, NullLogger& logger) {
    std::string error;
    probe::StoreConfig config;
    config.path = path;
    std::unique_ptr<probe::IStore> store = probe::create_store(config, logger, error);
    if (!store) {
        report_failure(__FILE__, __LINE__, "create_store returned null");
        return nullptr;
    }
    const probe::OpResult result = store->open();
    if (!result.ok()) {
        report_failure(__FILE__, __LINE__, "open failed: " + result.message);
    }
    return store;
}

void test_schema_and_insert() {
    NullLogger logger;
    std::unique_ptr<probe::IStore> store = open_store(work_path("nested/dir/filters.db"), logger);
    if (!store) {
        return;
    }
    CHECK_TRUE(std::filesystem::exists(work_path("nested/dir")));

    probe::Rule rule = make_rule("10.0.0.0/8", "any", 443, probe::kTcpProto);
    const probe::OpResult inserted = store->insert_rule(rule);
    CHECK_TRUE(inserted.ok());
    CHECK_TRUE(rule.id > 0);
    CHECK_TRUE(looks_like_iso8601_ms(rule.created_at));
    CHECK_TRUE(looks_like_iso8601_ms(rule.updated_at));
    CHECK_EQ(rule.created_at, rule.updated_at);

    // 允许重复规则（无唯一约束）。
    probe::Rule duplicate = make_rule("10.0.0.0/8", "any", 443, probe::kTcpProto);
    CHECK_TRUE(store->insert_rule(duplicate).ok());
    CHECK_TRUE(duplicate.id > rule.id);

    // 非规范规则拒绝写入。
    probe::Rule dirty = make_rule("10.1.2.3/8", "any", 0, probe::kAnyProto);
    const probe::OpResult dirty_result = store->insert_rule(dirty);
    CHECK_FALSE(dirty_result.ok());
    CHECK_EQ(std::string(probe::op_status_name(dirty_result.status)),
             std::string(probe::op_status_name(probe::OpStatus::kInvalidArgument)));

    std::vector<probe::Rule> rules;
    const probe::OpResult listed = store->list_rules(rules);
    CHECK_TRUE(listed.ok());
    CHECK_EQ(rules.size(), static_cast<std::size_t>(2));
    CHECK_EQ(rules[0].id, rule.id);
    CHECK_EQ(rules[1].id, duplicate.id);
    CHECK_EQ(rules[0].src_cidr, std::string("10.0.0.0/8"));
    CHECK_EQ(rules[0].dst_port, static_cast<std::uint16_t>(443));
    CHECK_EQ(rules[0].proto, probe::kTcpProto);

    // 重复 open 幂等。
    CHECK_TRUE(store->open().ok());
    store->close();
    store->close();
}

void test_update() {
    NullLogger logger;
    std::unique_ptr<probe::IStore> store = open_store(work_path("update/filters.db"), logger);
    if (!store) {
        return;
    }
    probe::Rule rule = make_rule("192.168.0.0/16", "any", 53, probe::kUdpProto);
    CHECK_TRUE(store->insert_rule(rule).ok());
    const std::string created_at = rule.created_at;

    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    rule.src_cidr = "192.168.1.0/24";
    rule.dst_port = 853;
    rule.proto = probe::kTcpProto;
    const probe::OpResult updated = store->update_rule(rule);
    CHECK_TRUE(updated.ok());
    // 契约：created_at 取库内旧值，updated_at 刷新。
    CHECK_EQ(rule.created_at, created_at);
    CHECK_FALSE(rule.updated_at == created_at);
    CHECK_TRUE(looks_like_iso8601_ms(rule.updated_at));

    std::vector<probe::Rule> rules;
    CHECK_TRUE(store->list_rules(rules).ok());
    CHECK_EQ(rules.size(), static_cast<std::size_t>(1));
    CHECK_EQ(rules[0].src_cidr, std::string("192.168.1.0/24"));
    CHECK_EQ(rules[0].dst_port, static_cast<std::uint16_t>(853));
    CHECK_EQ(rules[0].created_at, created_at);

    // id 不存在 → kNotFound。
    probe::Rule missing = make_rule("any", "any", 0, probe::kAnyProto);
    missing.id = 999999;
    const probe::OpResult missing_result = store->update_rule(missing);
    CHECK_FALSE(missing_result.ok());
    CHECK_EQ(std::string(probe::op_status_name(missing_result.status)),
             std::string(probe::op_status_name(probe::OpStatus::kNotFound)));
}

void test_delete() {
    NullLogger logger;
    std::unique_ptr<probe::IStore> store = open_store(work_path("delete/filters.db"), logger);
    if (!store) {
        return;
    }
    std::vector<std::int64_t> ids;
    for (int index = 0; index < 3; ++index) {
        probe::Rule rule = make_rule("any", "any", static_cast<std::uint16_t>(100 + index),
                                     probe::kAnyProto);
        CHECK_TRUE(store->insert_rule(rule).ok());
        ids.push_back(rule.id);
    }

    std::size_t deleted = 0;
    CHECK_TRUE(store->delete_rules({}, deleted).ok());
    CHECK_EQ(deleted, static_cast<std::size_t>(0));

    // 不存在的 id 被忽略，只统计实际删除行数。
    std::vector<std::int64_t> batch = {ids[0], ids[1], 424242};
    CHECK_TRUE(store->delete_rules(batch, deleted).ok());
    CHECK_EQ(deleted, static_cast<std::size_t>(2));

    std::vector<probe::Rule> rules;
    CHECK_TRUE(store->list_rules(rules).ok());
    CHECK_EQ(rules.size(), static_cast<std::size_t>(1));
    CHECK_EQ(rules[0].id, ids[2]);

    // 单条删除不存在的 id → 0 行。
    CHECK_TRUE(store->delete_rules({ids[0]}, deleted).ok());
    CHECK_EQ(deleted, static_cast<std::size_t>(0));
}

void test_persistence() {
    NullLogger logger;
    const std::string path = work_path("persist/filters.db");
    probe::Rule inserted;
    {
        std::unique_ptr<probe::IStore> store = open_store(path, logger);
        if (!store) {
            return;
        }
        inserted = make_rule("172.16.0.0/12", "10.0.0.0/8", 8080, probe::kTcpProto);
        CHECK_TRUE(store->insert_rule(inserted).ok());
        store->close();
    }
    {
        std::unique_ptr<probe::IStore> store = open_store(path, logger);
        if (!store) {
            return;
        }
        std::vector<probe::Rule> rules;
        CHECK_TRUE(store->list_rules(rules).ok());
        CHECK_EQ(rules.size(), static_cast<std::size_t>(1));
        CHECK_EQ(rules[0].dst_cidr, std::string("10.0.0.0/8"));
        CHECK_EQ(rules[0].dst_port, static_cast<std::uint16_t>(8080));
    }
}

void test_newer_schema_rejected() {
    NullLogger logger;
    const std::string path = work_path("future/filters.db");
    std::filesystem::create_directories(work_path("future"));
    sqlite3* raw = nullptr;
    CHECK_EQ(sqlite3_open(path.c_str(), &raw), SQLITE_OK);
    if (raw == nullptr) {
        return;
    }
    char* error_message = nullptr;
    sqlite3_exec(raw, "PRAGMA user_version = 2;", nullptr, nullptr, &error_message);
    if (error_message != nullptr) {
        sqlite3_free(error_message);
    }
    sqlite3_close(raw);

    std::string error;
    probe::StoreConfig config;
    config.path = path;
    std::unique_ptr<probe::IStore> store = probe::create_store(config, logger, error);
    const probe::OpResult result = store->open();
    CHECK_FALSE(result.ok());
    CHECK_EQ(std::string(probe::op_status_name(result.status)),
             std::string(probe::op_status_name(probe::OpStatus::kInternal)));
}

void test_corrupted_row_rejected() {
    NullLogger logger;
    const std::string path = work_path("corrupt/filters.db");
    std::unique_ptr<probe::IStore> store = open_store(path, logger);
    if (!store) {
        return;
    }
    probe::Rule rule = make_rule("any", "any", 80, probe::kAnyProto);
    CHECK_TRUE(store->insert_rule(rule).ok());
    store->close();

    // 绕过模块直接写一条非规范行，list 必须报 kStorageError。
    sqlite3* raw = nullptr;
    CHECK_EQ(sqlite3_open(path.c_str(), &raw), SQLITE_OK);
    if (raw != nullptr) {
        const std::string sql =
            "INSERT INTO filter_rules(src_cidr, dst_cidr, dst_port, proto, created_at,"
            " updated_at) VALUES('10.1.2.3/8', 'any', 80, 0, 'x', 'x');";
        char* error_message = nullptr;
        CHECK_EQ(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, &error_message), SQLITE_OK);
        if (error_message != nullptr) {
            sqlite3_free(error_message);
        }
        sqlite3_close(raw);
    }

    // A32：open 自身就要校验库中已有行，不能等到 list 才发现损坏。
    const probe::OpResult reopened = store->open();
    CHECK_FALSE(reopened.ok());
    CHECK_EQ(std::string(probe::op_status_name(reopened.status)),
             std::string(probe::op_status_name(probe::OpStatus::kStorageError)));
    // 同时 list 在未打开状态下也不会误报为成功。
    std::vector<probe::Rule> rules;
    CHECK_FALSE(store->list_rules(rules).ok());
}

void test_concurrent_access() {
    NullLogger logger;
    std::unique_ptr<probe::IStore> store = open_store(work_path("threads/filters.db"), logger);
    if (!store) {
        return;
    }
    constexpr int kThreads = 4;
    constexpr int kPerThread = 10;
    std::vector<std::thread> workers;
    for (int thread_index = 0; thread_index < kThreads; ++thread_index) {
        workers.emplace_back([&store, thread_index] {
            for (int index = 0; index < kPerThread; ++index) {
                probe::Rule rule = make_rule(
                    "any", "any",
                    static_cast<std::uint16_t>(1000 + thread_index * kPerThread + index),
                    probe::kAnyProto);
                const probe::OpResult result = store->insert_rule(rule);
                if (!result.ok()) {
                    report_failure(__FILE__, __LINE__, "concurrent insert failed");
                }
                std::vector<probe::Rule> snapshot;
                store->list_rules(snapshot);
            }
        });
    }
    for (std::thread& worker : workers) {
        worker.join();
    }
    std::vector<probe::Rule> rules;
    CHECK_TRUE(store->list_rules(rules).ok());
    CHECK_EQ(rules.size(), static_cast<std::size_t>(kThreads * kPerThread));
}

}  // namespace

int main() {
    std::error_code ignored;
    std::filesystem::remove_all(kWorkDir, ignored);

    test_schema_and_insert();
    test_update();
    test_delete();
    test_persistence();
    test_newer_schema_rejected();
    test_corrupted_row_rejected();
    test_concurrent_access();

    std::filesystem::remove_all(kWorkDir, ignored);

    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("store: all checks passed\n");
    return 0;
}
