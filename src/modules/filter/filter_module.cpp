// filter 模块：规则规范化 + 热替换快照（契约 probe/filter.hpp，语义 01-rule-model.md）。

#include <cstddef>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "probe/filter.hpp"
#include "probe/rule.hpp"
#include "probe/types.hpp"
#include "rule_text.hpp"
#include "snapshot.hpp"

namespace probe {
namespace {

OpResult normalize_rule(const RuleInput& input, Rule& output) {
    std::string src_text;
    std::string dst_text;
    std::string port_text;
    std::string proto_text;

    struct FieldRef {
        const char* name;
        const std::string& raw;
        std::string* trimmed;
    };
    const FieldRef fields[4] = {
        {"src_ip", input.src_ip, &src_text},
        {"dst_ip", input.dst_ip, &dst_text},
        {"dst_port", input.dst_port, &port_text},
        {"proto", input.proto, &proto_text},
    };
    for (const FieldRef& field : fields) {
        if (!filter_internal::trim_field(field.raw, *field.trimmed)) {
            return OpResult::failure(OpStatus::kInvalidArgument,
                                     std::string(field.name) +
                                         ": whitespace is only allowed at both ends");
        }
        if (field.trimmed->empty()) {
            return OpResult::failure(OpStatus::kInvalidArgument,
                                     std::string(field.name) +
                                         ": field is required (write \"any\" explicitly)");
        }
        if (field.trimmed->size() > filter_internal::kMaxFieldLength) {
            return OpResult::failure(OpStatus::kInvalidArgument,
                                     std::string(field.name) + ": field longer than " +
                                         std::to_string(filter_internal::kMaxFieldLength) +
                                         " characters");
        }
    }

    Rule rule;
    std::string error;
    if (!filter_internal::parse_cidr(src_text, rule.src_cidr, error)) {
        return OpResult::failure(OpStatus::kInvalidArgument, "src_ip: " + error);
    }
    if (!filter_internal::parse_cidr(dst_text, rule.dst_cidr, error)) {
        return OpResult::failure(OpStatus::kInvalidArgument, "dst_ip: " + error);
    }
    if (!filter_internal::parse_port(port_text, rule.dst_port, error)) {
        return OpResult::failure(OpStatus::kInvalidArgument, "dst_port: " + error);
    }
    if (!filter_internal::parse_proto(proto_text, rule.proto, error)) {
        return OpResult::failure(OpStatus::kInvalidArgument, "proto: " + error);
    }
    output = std::move(rule);
    return OpResult::success();
}

class Filter final : public IFilter {
public:
    Filter(const FilterConfig& config, ILogger& logger) : config_(config), logger_(logger) {
        // 启动即持有一个空快照（等价于规则表为空），避免 current() 返回 nullptr 造成空指针解引用；
        // 框架从 SQLite 加载完成后通过 replace() 发布真实快照。
        snapshot_ = std::make_shared<filter_internal::Snapshot>(
            std::vector<filter_internal::CompiledRule>{}, config_.default_allow_when_empty);
    }

    OpResult normalize(const RuleInput& input, Rule& output) override {
        return normalize_rule(input, output);
    }

    std::shared_ptr<const FilterSnapshot> build(const std::vector<Rule>& rules,
                                                OpResult& result) override {
        if (rules.size() > config_.max_rules) {
            // 与框架 RuleService 的预检形成双层防护（契约 filter.hpp build 注释）。
            result = OpResult::failure(OpStatus::kLimitExceeded,
                                       "rule count " + std::to_string(rules.size()) +
                                           " exceeds max_rules " +
                                           std::to_string(config_.max_rules));
            logger_.log(LogLevel::kWarn, "filter: " + result.message);
            return nullptr;
        }
        std::vector<filter_internal::CompiledRule> compiled;
        compiled.reserve(rules.size());
        for (std::size_t index = 0; index < rules.size(); ++index) {
            const Rule& source = rules[index];
            filter_internal::CompiledRule item;
            std::string detail;
            if (!filter_internal::cidr_to_netmask(source.src_cidr, item.src_net, item.src_mask)) {
                detail = "src_cidr is not canonical: " + source.src_cidr;
            } else if (!filter_internal::cidr_to_netmask(source.dst_cidr, item.dst_net,
                                                         item.dst_mask)) {
                detail = "dst_cidr is not canonical: " + source.dst_cidr;
            } else if (source.proto != kAnyProto && source.proto != kTcpProto &&
                       source.proto != kUdpProto) {
                detail = "proto is not one of 0/6/17";
            }
            if (!detail.empty()) {
                // 规则来源应是 store 读出的规范数据；不规范说明库被外部破坏。
                result = OpResult::failure(OpStatus::kStorageError,
                                           "rule id " + std::to_string(source.id) + ": " + detail);
                logger_.log(LogLevel::kError, "filter: " + result.message);
                return nullptr;
            }
            item.dst_port = source.dst_port;
            item.proto = source.proto;
            compiled.push_back(item);
        }
        result = OpResult::success();
        return std::make_shared<filter_internal::Snapshot>(
            std::move(compiled), config_.default_allow_when_empty);
    }

    std::shared_ptr<const FilterSnapshot> current() const override {
        return std::atomic_load(&snapshot_);
    }

    void replace(std::shared_ptr<const FilterSnapshot> snapshot) override {
        if (!snapshot) {
            logger_.log(LogLevel::kWarn, "filter: replace() with a null snapshot was ignored");
            return;
        }
        std::atomic_store(&snapshot_, std::move(snapshot));
    }

private:
    FilterConfig config_;
    ILogger& logger_;
    mutable std::shared_ptr<const FilterSnapshot> snapshot_;
};

}  // namespace

std::unique_ptr<IFilter> create_filter(const FilterConfig& config, ILogger& logger,
                                       std::string& error) {
    (void)error;  // 构造本身不会失败；保留参数以匹配契约签名。
    return std::make_unique<Filter>(config, logger);
}

}  // namespace probe
