#pragma once

// SQLite 持久化模块契约（contract-v1.2.1）。
// Schema 与迁移策略见 docs/interfaces/01-rule-model.md 第 4 节。

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "probe/rule.hpp"
#include "probe/types.hpp"

namespace probe {

struct StoreConfig {
    // 相对路径基于进程工作目录；实现负责创建父目录。
    std::string path = "/xbits/data/filters.db";
};

class IStore {
public:
    virtual ~IStore() = default;

    // 打开数据库、设置 PRAGMA、按 user_version 执行迁移。可重复调用（幂等）。
    virtual OpResult open() = 0;

    // 关闭连接。幂等；关闭后不得再调用其他方法。
    virtual void close() = 0;

    // 以下方法必须线程安全（内部串行化）。返回的规则为规范形式，按 id 升序。
    virtual OpResult list_rules(std::vector<Rule>& out) = 0;

    // 插入规范化规则。成功时回填 id、created_at、updated_at。
    // 首版允许重复规则（不做唯一约束）。
    virtual OpResult insert_rule(Rule& rule) = 0;

    // 按 id 更新规则（四元素可改）。成功时回填库内的 created_at 与新的 updated_at；
    // id 不存在返回 kNotFound。
    virtual OpResult update_rule(Rule& rule) = 0;

    // 按 id 批量删除，deleted 为实际删除行数；不存在的 id 忽略。
    virtual OpResult delete_rules(const std::vector<std::int64_t>& ids, std::size_t& deleted) = 0;
};

std::unique_ptr<IStore> create_store(const StoreConfig& config, ILogger& logger,
                                     std::string& error);

}  // namespace probe
