#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "probe/api.hpp"
#include "probe/filter.hpp"
#include "probe/rule.hpp"
#include "probe/store.hpp"
#include "probe/types.hpp"

namespace probe {

// 框架内部实现：把 store（SQLite，权威持久化）与 filter（内存快照）
// 串成一个写操作序列，保证“写库成功才发布新快照”。
// 所有写操作由同一把互斥锁串行化；读快照走 IFilter 的原子指针。
class RuleService final : public IRuleAdmin {
public:
    RuleService(IStore& store, IFilter& filter, ILogger& logger, std::size_t max_rules);

    // 启动时从 SQLite 加载并发布首个快照。
    OpResult load_initial();

    OpResult normalize(const RuleInput& input, Rule& out) override;
    OpResult list(std::vector<Rule>& out) override;
    OpResult add(const RuleInput& input, Rule& created) override;
    OpResult update(std::int64_t id, const RuleInput& input, Rule& updated) override;
    OpResult remove(const std::vector<std::int64_t>& ids, std::size_t& deleted) override;

private:
    std::shared_ptr<const FilterSnapshot> build_snapshot(const std::vector<Rule>& rules,
                                                        OpResult& result);

    IStore& store_;
    IFilter& filter_;
    ILogger& logger_;
    const std::size_t max_rules_;
    std::mutex mutex_;
    std::vector<Rule> rules_;
};

}  // namespace probe
