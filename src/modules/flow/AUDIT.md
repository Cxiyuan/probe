# FEAT-01 只读审计：流级双向副本筛选接入点

> 状态：实现前审计，**不含代码变更**；依赖 SPK-05 结论。
> 关联：issue #67 / SPK-05 #66 / ADR-0001 D2、OD-1 C 变体。
> 约束：所有构建/测试走 GitHub Actions，本地不编译。

## 1. 结论摘要

当前 probe 是**逐帧、单向**匹配：每个包独立跑规则，命中后直接 `dispatch`；没有流表，也没有“首包决策、反向包复用”的语义。要实现 FEAT-01，需要新增流级分类层，并让 `App::handle_frame()` 先走流表、再由流表调用现有 `IFilter` 做首包决策。

不建议把双向逻辑硬塞进 `Snapshot::matches()`：该接口按帧无状态、被任意线程调用；把流状态放进去会破坏契约，并让规则热更新/超时/容量不可控。

## 2. 现状审计

### 2.1 收包路径

`src/framework/src/app.cpp`：

- `App::capture_loop()` → `capture_->run([this](FrameView frame) { handle_frame(frame); })`
- `App::handle_frame()`：
  1. `frame_empty` 检查
  2. `stats_->on_captured(frame.size)`
  3. `filter_->current()->matches(frame)`
  4. 不命中 → `stats_->on_filtered_out(frame.size)`
  5. 命中 → `stats_->on_matched(frame.size)` → `dispatch_->submit(frame)`

结论：过滤与转发都在 capture 线程；新增流表不能做阻塞分配/IO，不能反压 capture。

### 2.2 过滤语义

`src/modules/filter/snapshot.cpp`：

- `parse_frame()` 解析单层 VLAN、IPv4、协议、**目的端口**（`dst_port`）；非首分片不解析端口。
- `rule_matches()` 只比较 `src_ip`、`dst_ip`、`dst_port`、`proto`。
- `Snapshot::matches()` 逐规则 OR；空规则表走 `default_allow_when_empty`；畸形 IPv4 不命中；非 IPv4 只可能被全通配规则命中。
- `src/modules/filter/filter_module.cpp` 的 `build()` 生成不可变快照，`replace()` 原子替换；规则热更新已存在。

缺口：

- 没有源端口解析；流身份需要解析两个端点端口（规则字段仍不新增 `src_port`）。
- 反向包（B→A）不会自动匹配 `src_ip=A,dst_ip=B` 的规则；需要按 client/server 正向 + 交换五元组回程两次评估。
- 没有 flow 生命周期/超时/容量/淘汰。
- 没有 flow 级统计/审计。

### 2.3 分发/统计

- `src/modules/dispatch/dispatch_module.cpp` 已有队列、健康、MTU、错误计数；`submit()` 在 capture 线程调用。
- `IStats` 现有 captured/filtered_out/matched 计数；新增 flow 统计需扩展接口或独立计数器，避免破坏 contract-v1.4.0。
- `IDispatch` 目前只面向 zeek；FEAT-03 会扩展双引擎，FEAT-01 不应把 Suricata 逻辑耦合进来。

### 2.4 异常/错误语义（现状 + FEAT-01 要求）

现状 `App::handle_frame()` 的 `try/catch` 覆盖统计、取快照、`matches()`、`submit()`，但 catch **只记日志、不转发、不计数**：这等于“静默丢弃”，既不是显式 fail-open，也不是可审计的 fail-closed。实现 FEAT-01 前必须把下面几类分开，不能一个 catch 吞掉：

| 类别 | 触发 | 现状 | FEAT-01 要求 |
| --- | --- | --- | --- |
| 帧不合法 | 截断/畸形 IPv4、非首分片未关联、非 IPv4 且无 any 规则 | `parse_frame()`/`matches()` 返回不命中，无异常 | fail-closed（不转发），计入 filtered，不建流；这是输入校验，不是内部错误 |
| 无快照 | 启动期/快照为空 | 不命中 | fail-closed + 审计 `no_snapshot`；热加载失败按 ADR 保留旧快照，正常不应出现 |
| 筛选器/流表内部错误 | 快照访问异常、流表分配失败、不变量破坏 | catch 仅日志 + 丢帧 | **默认 fail-open + 审计/告警**（可配置 fail-closed）；审计 `filter_internal_error`，限频日志；不得抛出 capture 线程 |
| 流表容量耗尽 | 新流无可用槽位 | 无（尚未实现） | 新流 fail-closed + 审计 `flow_capacity_exhausted`，已有流继续；可配置 fail-open |
| dispatch 错误 | `dispatch_->submit()` 抛异常/队列不可用 | catch 仅日志 + 丢帧 | 无法 fail-open 到同一个失败的下发路径；审计 `dispatch_error`，不终止 capture；由 dispatch 健康/队列策略处理 |
| capture 循环异常 | `capture_->run()` 抛出 | 记日志 + SIGTERM 停机 | 保持现有语义：整条采集故障，不能按帧 fail-open |

- fail-open 的实现必须是“仍调用 `dispatch_->submit()`”；若该调用本身是异常源，则不能声称 fail-open，只能审计丢帧。
- catch 中不得再抛异常；审计计数必须无阻塞/无分配或使用预分配计数器，避免异常路径再次失败。
- 配置项：`filter.internal_error_policy = fail_open|fail_closed`（默认 `fail_open`）、`flow.capacity_policy = fail_closed|fail_open`（默认 `fail_closed`）；两者独立，不得合并成一个开关。
- ICMP 无流表、仅 any 规则匹配；其错误路径按“帧不合法/正常不命中”处理，不进入内部错误 fail-open。

## 3. 候选接入方案

### 方案 A：新增流级分类层（推荐）

- 新增 `IFlowClassifier`/`FlowTable`（名称待定），位于 `App::handle_frame()` 与 `IFilter` 之间：
  - 解析 canonical key；
  - 查表：命中则复用决策；未命中则调用 `IFilter` 当前快照决策并插入；
  - allow → `dispatch_->submit()`；deny → stats。
- 优点：`IFilter` 契约不变；流表可独立测试/限容/超时；后续 Suricata fan-out 可复用。
- 缺点：需新增接口/模块；capture 线程多一次查表。
- 需要定：flow key（含 ifindex/session、VLAN）、分片缓存参数、超时、容量/淘汰、deny cache（SPK-05）；已 Accepted 的规则语义/热加载语义不重开。

### 方案 B：扩展 `IFilter` 增加有状态接口

- `IFilter::classify_flow(frame)` 内部维护流表。
- 优点：调用点少。
- 缺点：`IFilter` 当前强调不可变快照/任意线程 `matches()`；加状态会破坏契约，且规则服务/测试需要重建。除非 contract 升级，不建议。

### 方案 C：无状态双向评估

- 每帧生成 canonical key，对正/反两个方向各跑一次规则；不建流表。
- 优点：改动最小，能实现“正反向同规则命中”。
- 缺点：不是真正流级；无法复用首包决策，无法做 flow 超时/统计/容量；与 ADR 的 flow-level 目标不符。只能作为临时过渡，不作为 FEAT-01 完成标准。

## 4. 建议的实现边界（待 SPK-05 冻结）

- key：`(capture ifindex/session, optional VLAN ID, proto, endpoint A(IP,port), endpoint B(IP,port))` canonical 化；canonical 只用于流身份。IPv4 分片按 ADR §3.4 做有界关联（键含 ifindex/session、VLAN、src、dst、proto、ip_id），未关联 fail-closed。
- 规则：按 client/server 语义正向 + 交换五元组回程两次评估（`src_ip`=客户端、`dst_ip`=服务端、`dst_port`=服务端端口）；不按 canonical 方向评估，不新增 `src_port` 规则字段。
- 表：容量上限、超时、淘汰、deny cache；capture 线程无阻塞分配。
- 决策：首包用现有 `FilterSnapshot`；反向包复用；**已允许流保持到 idle timeout，规则删除不主动拆流；新流立即用新规则；热加载清空 deny cache；快照失败保留旧快照并告警**（ADR §3.4 已 Accepted）。
- 统计：flow_new/flow_hit/flow_timeout/flow_evict/flow_deny；与现有 stats 分开或扩展。
- 集成：`App::handle_frame()` 改为调用 classifier；`dispatch_->submit()` 不变；Suricata fan-out 留给 FEAT-03。
- 失败默认分开：容量耗尽时**新流 fail-closed + 审计、已有流继续**（可配置 fail-open）；筛选器内部错误默认 **fail-open + 审计/告警**（可配置 fail-closed）。不得混成一个“丢弃/拒绝”。
- 异常分类：`App::handle_frame()` 的 catch 必须按 §2.4 区分帧不合法、无快照、filter/flow 内部错误、dispatch 错误；只有 filter/flow 内部错误默认 fail-open，帧不合法仍是 fail-closed，dispatch 错误只能审计丢帧。审计计数器与限频日志在实现时一起落地。

## 5. 测试清单（实现时）

- 正反向：A→B 命中规则，B→A 同 flow 复用；反向首包也能建流。
- 规则：源/目的 IP、目的端口、TCP/UDP/any；空表默认；全通配；非 IPv4/畸形/VLAN/分片；`any`/CIDR 组合正反向不误判。
- 生命周期：TCP/UDP 超时；长连接续期；淘汰；表满新流 fail-closed、已有流继续。
- 热加载：新流立即用新规则；已允许流保持到 idle timeout；删除规则不拆流；deny cache 被清空；快照失败保留旧快照。
- 内部错误：默认 fail-open + 审计；配置 fail-closed 后可测。
- 异常注入：截断/畸形 IPv4 → 不转发、无 `filter_internal_error`；filter/flow 抛异常 → 默认仍 `submit()` 并审计，fail-closed 配置下丢弃并审计；`submit()` 抛异常 → 审计 `dispatch_error`、capture 不退出；无快照 → 丢弃并审计 `no_snapshot`。
- 并发/性能：capture 线程无阻塞；1 Gbps 方法见 SPK-05；不写虚假数字。
- 回归：现有 filter/capture/dispatch 测试全绿；API/stats 不破坏。

## 6. 风险

- 在 capture 线程做哈希/分配可能影响 PPS；需要预分配/分片/容量上限。
- 按 canonical 方向评估规则会把 client/server 语义弄错；必须正向 + 交换五元组回程两次评估。
- 非首分片/ICMP 处理不当会绕过过滤或误丢；分片按 ADR 有界关联，ICMP 仅 any 规则。
- 已允许流保持到 idle timeout 是 ADR 的有意语义，不是“旧 allow 绕过”；若要改成热更新即拆流，需新决策。
- 容量耗尽 fail-closed 与内部错误 fail-open 若混用，会造成盲区或误丢；必须分开测试/配置。
- 统计接口扩展可能影响现有 API/contract；需单独评审。

## 7. 本 PR 不做什么

- 不新增流表代码；不修改 `App::handle_frame()`；不扩展 `IFilter`。
- 不实现 Suricata/fan-out、spool、connector。
- 不把方案 A 当作已批准；等 SPK-05 结论和评审。

## 8. 实现记录（FEAT-01）

> 追加于实现阶段；上文保留实现前审计原貌。

### 8.1 落地文件

- `src/framework/include/probe/packet.hpp` + `src/framework/src/packet.cpp`：filter/flow 共享解析器（单层 VLAN、IPv4 校验、端口仅首片/未分片 TCP/UDP）。
- `src/framework/include/probe/flow.hpp`：`FlowPolicy`、`FlowConfig`、`FlowCallbacks`、`IFlowClassifier`、工厂。
- `src/modules/flow/flow_module.cpp`：流表、deny cache、有界分片关联、LRU/超时、审计。
- `src/framework/include/probe/filter.hpp`：`FilterSnapshot::matches_flow()` 默认退化为 `matches()`；生产 `Snapshot` 覆盖为正向 + 交换五元组回程。
- `src/framework/src/app.cpp`：`App::handle_frame()` 改为调用 classifier；内部错误按 `flow.internal_error_policy` 兜底（默认 fail-open），dispatch 异常单独审计。
- `src/framework/include/probe/stats.hpp`、`stats_module.cpp`、`api_module.cpp`：`FlowEvent`/`FlowGauges`/`FlowCounters`；`/api/v1/stats` 增加 `flow` 对象；停机摘要追加 flow 计数。
- `src/framework/src/config.cpp`：`flow` 配置段（10 个键，含范围校验、`--print-config` 输出）。
- `tests/unit/flow/flow_test.cpp`、`tests/unit/filter/filter_test.cpp`、`tests/unit/stats/stats_test.cpp`、`tests/unit/api/api_test.cpp`、`src/framework/tests/test_framework.cpp`：覆盖验收项。

### 8.2 默认值与策略

- `max_flows=65536`；TCP idle 300s、UDP 30s；deny cache TTL 30s / 16384 条。
- `capacity_policy=fail_closed`（新流丢弃 + 审计，已有流继续）；`internal_error_policy=fail_open`。
- 分片有界关联：窗口 1000ms、1024 帧、4MiB；未关联/溢出/超时一律不进入 fan-out。
- canonical key 使用 `FrameView::ifindex`（非 0），否则 `FlowConfig::session_id`；VLAN 作为附加维度；规则评估始终按 client/server 语义双向评估。
- 空规则表按 `default_allow_when_empty` 逐帧判定、不建流；ICMP/其它协议不建流，逐包双向判定。

### 8.3 统计口径

- 计数：new/hit/deny/deny_cache_hit/deny_cache_evict/timeout/evict/capacity_drop/internal_error/no_snapshot/dispatch_error/malformed/fragment_*。
- gauge：active_flows、deny_cache_entries、buffered_fragments、buffered_fragment_bytes。
  运行期包计数满足 `captured = matched + filtered_out + buffered_fragments`；进程退出时缓存分片不再回填，不保证该等式。
- flow 模块审计日志限频（30s），日志失败不得改变 fail-closed 决策；App 的 dispatch 错误日志按 1/1000 抽样。

### 8.4 验证

- 全部构建、单测、sanitizer、覆盖率与 e2e 均由 GitHub Actions 执行；本地不编译。
- 测试注入点仅在 `flow_testing`（测试时钟、错误注入），生产路径不调用。
