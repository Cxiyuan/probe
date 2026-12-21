#include "rule_service.hpp"

#include <algorithm>
#include <cstddef>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace probe {

RuleService::RuleService(IStore& store, IFilter& filter, ILogger& logger, std::size_t max_rules)
    : store_(store), filter_(filter), logger_(logger), max_rules_(max_rules) {}

std::shared_ptr<const FilterSnapshot> RuleService::build_snapshot(const std::vector<Rule>& rules,
                                                                 OpResult& result) {
    return filter_.build(rules, result);
}

OpResult RuleService::load_initial() {
    std::lock_guard<std::mutex> lock(mutex_);

    std::vector<Rule> loaded;
    OpResult result = store_.list_rules(loaded);
    if (!result.ok()) {
        return result;
    }
    if (loaded.size() > max_rules_) {
        return OpResult::failure(OpStatus::kLimitExceeded,
                                 "database contains " + std::to_string(loaded.size()) +
                                     " rules, but max_rules is " +
                                     std::to_string(max_rules_));
    }

    auto snapshot = build_snapshot(loaded, result);
    if (!snapshot) {
        if (result.ok()) {
            return OpResult::failure(OpStatus::kInternal, "failed to build filter snapshot");
        }
        return result;
    }

    rules_ = std::move(loaded);
    filter_.replace(std::move(snapshot));
    logger_.log(LogLevel::kInfo,
                "loaded " + std::to_string(rules_.size()) + " filter rule(s) from store");
    return OpResult::success();
}

OpResult RuleService::normalize(const RuleInput& input, Rule& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    return filter_.normalize(input, out);
}

OpResult RuleService::list(std::vector<Rule>& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    out = rules_;
    return OpResult::success();
}

OpResult RuleService::add(const RuleInput& input, Rule& created) {
    std::lock_guard<std::mutex> lock(mutex_);

    if (rules_.size() >= max_rules_) {
        return OpResult::failure(OpStatus::kLimitExceeded,
                                 "rule limit reached (max_rules=" + std::to_string(max_rules_) +
                                     ")");
    }

    Rule candidate;
    OpResult result = filter_.normalize(input, candidate);
    if (!result.ok()) {
        return result;
    }
    candidate.id = 0;

    std::vector<Rule> next = rules_;
    next.push_back(candidate);
    auto snapshot = build_snapshot(next, result);
    if (!snapshot) {
        if (result.ok()) {
            return OpResult::failure(OpStatus::kInternal, "failed to build filter snapshot");
        }
        return result;
    }

    // 先写库；写库失败则丢弃新快照，内存规则不变（FR-3）。
    result = store_.insert_rule(candidate);
    if (!result.ok()) {
        return result;
    }

    next.back() = candidate;
    filter_.replace(std::move(snapshot));
    rules_ = std::move(next);
    created = candidate;
    logger_.log(LogLevel::kInfo, "added filter rule id=" + std::to_string(created.id));
    return OpResult::success();
}

OpResult RuleService::update(std::int64_t id, const RuleInput& input, Rule& updated) {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto found = std::find_if(rules_.begin(), rules_.end(),
                                    [id](const Rule& rule) { return rule.id == id; });
    if (found == rules_.end()) {
        return OpResult::failure(OpStatus::kNotFound,
                                 "filter rule id=" + std::to_string(id) + " not found");
    }
    const auto index = static_cast<std::size_t>(found - rules_.begin());

    Rule candidate;
    OpResult result = filter_.normalize(input, candidate);
    if (!result.ok()) {
        return result;
    }
    candidate.id = id;
    candidate.created_at = rules_[index].created_at;

    std::vector<Rule> next = rules_;
    next[index] = candidate;
    auto snapshot = build_snapshot(next, result);
    if (!snapshot) {
        if (result.ok()) {
            return OpResult::failure(OpStatus::kInternal, "failed to build filter snapshot");
        }
        return result;
    }

    result = store_.update_rule(candidate);
    if (!result.ok()) {
        return result;
    }

    next[index] = candidate;
    filter_.replace(std::move(snapshot));
    rules_ = std::move(next);
    updated = candidate;
    logger_.log(LogLevel::kInfo, "updated filter rule id=" + std::to_string(id));
    return OpResult::success();
}

OpResult RuleService::remove(const std::vector<std::int64_t>& ids, std::size_t& deleted) {
    std::lock_guard<std::mutex> lock(mutex_);

    if (ids.empty()) {
        return OpResult::failure(OpStatus::kInvalidArgument, "ids must not be empty");
    }

    std::vector<Rule> next;
    next.reserve(rules_.size());
    for (const auto& rule : rules_) {
        bool remove_rule = false;
        for (const std::int64_t id : ids) {
            if (rule.id == id) {
                remove_rule = true;
                break;
            }
        }
        if (!remove_rule) {
            next.push_back(rule);
        }
    }

    OpResult result;
    auto snapshot = build_snapshot(next, result);
    if (!snapshot) {
        if (result.ok()) {
            return OpResult::failure(OpStatus::kInternal, "failed to build filter snapshot");
        }
        return result;
    }

    result = store_.delete_rules(ids, deleted);
    if (!result.ok()) {
        return result;
    }

    const std::size_t locally_removed = rules_.size() - next.size();
    filter_.replace(std::move(snapshot));
    rules_ = std::move(next);

    if (deleted != locally_removed) {
        logger_.log(LogLevel::kWarn,
                    "store deleted " + std::to_string(deleted) + " row(s), but " +
                        std::to_string(locally_removed) +
                        " cached rule(s) matched; database may have been modified externally");
    }
    logger_.log(LogLevel::kInfo, "deleted " + std::to_string(deleted) + " filter rule(s)");
    return OpResult::success();
}

}  // namespace probe
