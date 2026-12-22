// store 模块：SQLite 持久化（契约 probe/store.hpp，schema 与迁移见 01-rule-model.md 第 4 节）。
//
// 并发模型：单连接 + 内部互斥锁串行化所有接口调用（契约要求线程安全）。
// 所有 SQL 一律参数化绑定，不做字符串拼接。

#include <sqlite3.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "canonical.hpp"
#include "probe/rule.hpp"
#include "probe/store.hpp"
#include "probe/types.hpp"

namespace probe {
namespace {

constexpr int kSupportedSchemaVersion = 1;

constexpr const char* kCreateTableSql =
    "CREATE TABLE IF NOT EXISTS filter_rules ("
    "    id         INTEGER PRIMARY KEY AUTOINCREMENT,"
    "    src_cidr   TEXT    NOT NULL,"
    "    dst_cidr   TEXT    NOT NULL,"
    "    dst_port   INTEGER NOT NULL DEFAULT 0 CHECK (dst_port BETWEEN 0 AND 65535),"
    "    proto      INTEGER NOT NULL DEFAULT 0 CHECK (proto IN (0, 6, 17)),"
    "    created_at TEXT    NOT NULL,"
    "    updated_at TEXT    NOT NULL"
    ");";

class Statement {
public:
    Statement(sqlite3* db, const char* sql) {
        rc_ = sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr);
    }

    ~Statement() {
        if (stmt_ != nullptr) {
            sqlite3_finalize(stmt_);
        }
    }

    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    bool ok() const noexcept { return rc_ == SQLITE_OK && stmt_ != nullptr; }
    sqlite3_stmt* get() const noexcept { return stmt_; }

private:
    sqlite3_stmt* stmt_ = nullptr;
    int rc_ = SQLITE_ERROR;
};

std::string text_column(sqlite3_stmt* stmt, int index) {
    const unsigned char* text = sqlite3_column_text(stmt, index);
    if (text == nullptr) {
        return std::string();
    }
    return std::string(reinterpret_cast<const char*>(text));
}

class SqliteStore final : public IStore {
public:
    SqliteStore(StoreConfig config, ILogger& logger)
        : config_(std::move(config)), logger_(logger) {}

    ~SqliteStore() override {
        close_locked();
    }

    OpResult open() override {
        std::lock_guard<std::mutex> guard(mutex_);
        if (db_ != nullptr) {
            return OpResult::success();  // 幂等
        }
        if (config_.path.empty()) {
            return failure(OpStatus::kInvalidArgument, "store path is empty");
        }
        const std::filesystem::path file_path(config_.path);
        if (file_path.has_parent_path() && !file_path.parent_path().empty()) {
            std::error_code error_code;
            std::filesystem::create_directories(file_path.parent_path(), error_code);
            if (error_code) {
                return failure(OpStatus::kStorageError,
                               "cannot create directory " + file_path.parent_path().string() +
                                   ": " + error_code.message());
            }
        }
        sqlite3* handle = nullptr;
        const int rc = sqlite3_open_v2(
            config_.path.c_str(), &handle,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr);
        if (rc != SQLITE_OK) {
            const std::string message =
                handle != nullptr ? std::string(sqlite3_errmsg(handle)) : std::string(sqlite3_errstr(rc));
            if (handle != nullptr) {
                sqlite3_close(handle);
            }
            return failure(OpStatus::kStorageError, "cannot open database: " + message);
        }
        db_ = handle;
        OpResult result = apply_pragmas_locked();
        if (result.ok()) {
            result = migrate_locked();
        }
        if (result.ok()) {
            // A32：open 也要校验库中已有行，不能只在 list 时才发现损坏，否则带着坏库启动。
            std::vector<Rule> existing;
            result = read_all_locked(existing);
        }
        if (!result.ok()) {
            close_locked();
            logger_.log(LogLevel::kError, "store: open failed: " + result.message);
            return result;
        }
        logger_.log(LogLevel::kInfo, "store: opened " + config_.path);
        return OpResult::success();
    }

    void close() override {
        std::lock_guard<std::mutex> guard(mutex_);
        close_locked();
    }

    OpResult list_rules(std::vector<Rule>& out) override {
        std::lock_guard<std::mutex> guard(mutex_);
        if (db_ == nullptr) {
            return failure(OpStatus::kInternal, "store is not open");
        }
        return read_all_locked(out);
    }

    OpResult insert_rule(Rule& rule) override {
        std::lock_guard<std::mutex> guard(mutex_);
        if (db_ == nullptr) {
            return failure(OpStatus::kInternal, "store is not open");
        }
        if (!store_internal::is_canonical_rule(rule)) {
            return failure(OpStatus::kInvalidArgument, "rule is not in canonical form");
        }
        const std::string timestamp = store_internal::utc_now_iso8601_ms();
        Statement statement(db_,
                            "INSERT INTO filter_rules(src_cidr, dst_cidr, dst_port, proto,"
                            " created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?);");
        if (!statement.ok()) {
            return db_failure("cannot insert rule");
        }
        if (!bind_rule(statement.get(), rule, 1) ||
            sqlite3_bind_text(statement.get(), 5, timestamp.c_str(), -1, SQLITE_TRANSIENT) !=
                SQLITE_OK ||
            sqlite3_bind_text(statement.get(), 6, timestamp.c_str(), -1, SQLITE_TRANSIENT) !=
                SQLITE_OK) {
            return db_failure("cannot bind insert parameters");
        }
        if (sqlite3_step(statement.get()) != SQLITE_DONE) {
            return db_failure("cannot insert rule");
        }
        rule.id = sqlite3_last_insert_rowid(db_);
        rule.created_at = timestamp;
        rule.updated_at = timestamp;
        return OpResult::success();
    }

    OpResult update_rule(Rule& rule) override {
        std::lock_guard<std::mutex> guard(mutex_);
        if (db_ == nullptr) {
            return failure(OpStatus::kInternal, "store is not open");
        }
        if (rule.id <= 0) {
            return failure(OpStatus::kInvalidArgument, "rule id must be positive");
        }
        if (!store_internal::is_canonical_rule(rule)) {
            return failure(OpStatus::kInvalidArgument, "rule is not in canonical form");
        }
        std::string created_at;
        {
            Statement select(db_, "SELECT created_at FROM filter_rules WHERE id = ?;");
            if (!select.ok()) {
                return db_failure("cannot read rule");
            }
            if (sqlite3_bind_int64(select.get(), 1, rule.id) != SQLITE_OK) {
                return db_failure("cannot bind rule id");
            }
            const int rc = sqlite3_step(select.get());
            if (rc == SQLITE_DONE) {
                return failure(OpStatus::kNotFound, "rule id " + std::to_string(rule.id) +
                                                       " does not exist");
            }
            if (rc != SQLITE_ROW) {
                return db_failure("cannot read rule");
            }
            created_at = text_column(select.get(), 0);
        }
        const std::string updated_at = store_internal::utc_now_iso8601_ms();
        Statement statement(db_,
                            "UPDATE filter_rules SET src_cidr = ?, dst_cidr = ?, dst_port = ?,"
                            " proto = ?, updated_at = ? WHERE id = ?;");
        if (!statement.ok()) {
            return db_failure("cannot update rule");
        }
        if (!bind_rule(statement.get(), rule, 1) ||
            sqlite3_bind_text(statement.get(), 5, updated_at.c_str(), -1, SQLITE_TRANSIENT) !=
                SQLITE_OK ||
            sqlite3_bind_int64(statement.get(), 6, rule.id) != SQLITE_OK) {
            return db_failure("cannot bind update parameters");
        }
        if (sqlite3_step(statement.get()) != SQLITE_DONE) {
            return db_failure("cannot update rule");
        }
        if (sqlite3_changes(db_) != 1) {
            return failure(OpStatus::kNotFound, "rule id " + std::to_string(rule.id) +
                                                   " does not exist");
        }
        // 契约要求两个时间戳都回填库内的值：created_at 保持旧值，updated_at 为本次刷新值。
        rule.created_at = created_at;
        rule.updated_at = updated_at;
        return OpResult::success();
    }

    OpResult delete_rules(const std::vector<std::int64_t>& ids, std::size_t& deleted) override {
        std::lock_guard<std::mutex> guard(mutex_);
        deleted = 0;
        if (db_ == nullptr) {
            return failure(OpStatus::kInternal, "store is not open");
        }
        if (ids.empty()) {
            return OpResult::success();
        }
        if (!exec_locked("BEGIN IMMEDIATE;")) {
            return db_failure("cannot begin transaction");
        }
        Statement statement(db_, "DELETE FROM filter_rules WHERE id = ?;");
        if (!statement.ok()) {
            exec_locked("ROLLBACK;");
            return db_failure("cannot prepare delete");
        }
        std::size_t removed = 0;
        for (const std::int64_t id : ids) {
            if (sqlite3_bind_int64(statement.get(), 1, id) != SQLITE_OK) {
                exec_locked("ROLLBACK;");
                return db_failure("cannot bind delete id");
            }
            if (sqlite3_step(statement.get()) != SQLITE_DONE) {
                exec_locked("ROLLBACK;");
                return db_failure("cannot delete rule");
            }
            removed += static_cast<std::size_t>(sqlite3_changes(db_));
            sqlite3_reset(statement.get());
            sqlite3_clear_bindings(statement.get());
        }
        if (!exec_locked("COMMIT;")) {
            exec_locked("ROLLBACK;");
            return db_failure("cannot commit delete");
        }
        deleted = removed;
        return OpResult::success();
    }

private:
    // 读取全部规则并做规范形式校验；非法行视为库损坏（A32：open 与 list 共用同一条路径）。
    OpResult read_all_locked(std::vector<Rule>& out) {
        out.clear();
        Statement statement(db_,
                            "SELECT id, src_cidr, dst_cidr, dst_port, proto, created_at, updated_at"
                            " FROM filter_rules ORDER BY id ASC;");
        if (!statement.ok()) {
            return db_failure("cannot read rules");
        }
        while (true) {
            const int rc = sqlite3_step(statement.get());
            if (rc == SQLITE_DONE) {
                break;
            }
            if (rc != SQLITE_ROW) {
                return db_failure("cannot read rules");
            }
            Rule rule;
            rule.id = sqlite3_column_int64(statement.get(), 0);
            rule.src_cidr = text_column(statement.get(), 1);
            rule.dst_cidr = text_column(statement.get(), 2);
            rule.dst_port = static_cast<std::uint16_t>(sqlite3_column_int(statement.get(), 3));
            rule.proto = static_cast<std::uint8_t>(sqlite3_column_int(statement.get(), 4));
            rule.created_at = text_column(statement.get(), 5);
            rule.updated_at = text_column(statement.get(), 6);
            if (!store_internal::is_canonical_rule(rule)) {
                logger_.log(LogLevel::kError, "store: rule id " + std::to_string(rule.id) +
                                                 " is not in canonical form");
                return failure(OpStatus::kStorageError,
                               "stored rule id " + std::to_string(rule.id) +
                                   " is not in canonical form (database corrupted)");
            }
            out.push_back(std::move(rule));
        }
        return OpResult::success();
    }

    OpResult failure(OpStatus status, std::string message) const {
        return OpResult::failure(status, std::move(message));
    }

    std::string db_message_locked() const {
        if (db_ == nullptr) {
            return "store is not open";
        }
        return std::string(sqlite3_errmsg(db_));
    }

    OpResult db_failure(const char* prefix) const {
        return failure(OpStatus::kStorageError, std::string(prefix) + ": " + db_message_locked());
    }

    bool exec_locked(const char* sql) {
        char* error_message = nullptr;
        const int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &error_message);
        if (error_message != nullptr) {
            sqlite3_free(error_message);
        }
        return rc == SQLITE_OK;
    }

    bool bind_rule(sqlite3_stmt* statement, const Rule& rule, int first_index) const {
        return sqlite3_bind_text(statement, first_index, rule.src_cidr.c_str(), -1,
                                 SQLITE_TRANSIENT) == SQLITE_OK &&
               sqlite3_bind_text(statement, first_index + 1, rule.dst_cidr.c_str(), -1,
                                 SQLITE_TRANSIENT) == SQLITE_OK &&
               sqlite3_bind_int(statement, first_index + 2, static_cast<int>(rule.dst_port)) ==
                   SQLITE_OK &&
               sqlite3_bind_int(statement, first_index + 3, static_cast<int>(rule.proto)) ==
                   SQLITE_OK;
    }

    OpResult apply_pragmas_locked() {
        const char* pragmas[] = {
            "PRAGMA journal_mode = WAL;",
            "PRAGMA synchronous = NORMAL;",
            "PRAGMA busy_timeout = 3000;",
            "PRAGMA foreign_keys = ON;",
        };
        for (const char* pragma : pragmas) {
            if (!exec_locked(pragma)) {
                return db_failure("cannot apply pragma");
            }
        }
        return OpResult::success();
    }

    bool query_int_locked(const char* sql, int& out) {
        Statement statement(db_, sql);
        if (!statement.ok()) {
            return false;
        }
        if (sqlite3_step(statement.get()) != SQLITE_ROW) {
            return false;
        }
        out = sqlite3_column_int(statement.get(), 0);
        return true;
    }

    OpResult migrate_locked() {
        int version = 0;
        if (!query_int_locked("PRAGMA user_version;", version)) {
            return db_failure("cannot read user_version");
        }
        if (version > kSupportedSchemaVersion) {
            return failure(OpStatus::kInternal, "database schema v" + std::to_string(version) +
                                                    " is newer than supported v" +
                                                    std::to_string(kSupportedSchemaVersion));
        }
        if (version == kSupportedSchemaVersion) {
            return OpResult::success();
        }
        if (!exec_locked("BEGIN IMMEDIATE;")) {
            return db_failure("cannot begin migration transaction");
        }
        if (!exec_locked(kCreateTableSql) ||
            !exec_locked("PRAGMA user_version = 1;") || !exec_locked("COMMIT;")) {
            exec_locked("ROLLBACK;");
            return db_failure("cannot migrate schema to v1");
        }
        logger_.log(LogLevel::kInfo, "store: schema migrated to v1");
        return OpResult::success();
    }

    void close_locked() {
        if (db_ != nullptr) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
    }

    StoreConfig config_;
    ILogger& logger_;
    std::mutex mutex_;
    sqlite3* db_ = nullptr;
};

}  // namespace

std::unique_ptr<IStore> create_store(const StoreConfig& config, ILogger& logger,
                                     std::string& error) {
    (void)error;  // 构造本身不会失败；保留参数以匹配契约签名。
    return std::make_unique<SqliteStore>(config, logger);
}

}  // namespace probe
