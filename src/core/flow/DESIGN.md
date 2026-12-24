# SPK-05：流表与双向筛选性能验证（WP0 草案）

> 状态：WP0 技术验证草案，**不是已冻结实现**。
> 关联：issue #66 / ADR-0001 第 1–4 节、D2/OD-1 C 变体。
> 约束：所有构建/测试走 GitHub Actions，本地不编译。

## 1. 目标

验证“流级双向副本筛选”的 key、生命周期、并发和性能边界：一条流只决策一次，两个方向共享同一结果；probe 只旁路复制/转发，不阻断、不修改原始流量。

## 2. 现状（只读审计）

- `src/framework/src/app.cpp` 的 `App::handle_frame()` 对每帧调用 `filter_->current()->matches(frame)`，命中后 `dispatch_->submit(frame)`；没有流表，正反向包各自独立匹配。
- `src/modules/filter/snapshot.cpp` 的 `parse_frame()` 只解析目的端口（`dst_port`），规则也是 `src_ip/dst_ip/dst_port/proto`；反向包若源/目的互换，不会自动命中同一条规则。
- `src/modules/filter/filter_module.cpp` 构建不可变规则快照；热更新通过原子替换，现有语义可复用。
- 单 capture 线程；`dispatch` 已有队列/健康/MTU 处理，不能在其前面引入阻塞分配。

## 3. 流 key（按 ADR 已定语义）

ADR §3.4 的规范五元组是 `{proto, endpoint A(IP,port), endpoint B(IP,port)}`，端点按稳定顺序规范化；已解析 VLAN 时把 **VLAN ID** 作为附加维度；即使 v1 单 capture 接口，也保留 **capture ifindex/session** 维度，避免未来多接口串流。

```text
(capture_ifindex/session, optional vlan_id, proto, endpoint A(IP,port), endpoint B(IP,port))
```

- canonical 化只用于**流身份**，不改变规则语义；规则仍按 client/server 语义评估（见第 5 节）。
- 首包可以是正向或回程：回程首包通过交换五元组匹配规则并建流，后续正向包复用该流。
- 非 TCP/UDP（含 ICMP）：按 ADR 4.6，v1 **不做 ICMP 流表**，只允许 `proto=any` 且 `dst_port=any` 的规则逐包放行副本；不扩展 type/code 规则字段。若未来扩展，type/code 只能进流 key 防串流，不能作为 v1 规则字段。
- VLAN：单层 802.1Q 沿用现有解析；QinQ/IPv6/VXLAN 不在 v1。
- IPv4 分片：按 ADR §3.4 做**有界分片关联**，不是“非首片直接丢”或“IP-only 伪流”。分片键 `(capture ifindex/session, VLAN ID, src, dst, proto, ip_id)`；非首分片在首分片到达前进入有界短窗口缓存，首片判定后统一放行/丢弃；超时或缓存溢出丢弃副本并审计。**任何未关联分片不得进入 fan-out（fail-closed）。** 只留缓存大小/超时等实现参数给 WP0。
- 畸形 IPv4：不建流、不命中（沿用现有 `kMalformedIpv4` 策略）。

## 4. 流表与生命周期

- 每个 flow 保存：key（含 ifindex/session、VLAN）、首次/最后时间、方向状态、决策（allow/deny）、计数；规则热加载不要求把 snapshot generation 存进 flow。
- 首包：按当前规则快照决策；反向包：先查表，命中则复用决策；不重复跑规则。
- **已允许流**：保持到 idle timeout，活跃包刷新；规则删除不主动拆已建流。这是 ADR §3.4 的已 Accepted 语义，避免半流中断。
- **deny cache**：流一旦拒绝，进入有界短超时 deny cache，避免每包重算；规则热加载时**清空 deny cache**，让新规则尽快生效。新流立即使用新规则。
- **规则快照失败**：保留旧快照并告警；不得静默切换到空规则/全放行。
- 超时（建议默认，WP0 实测/可配置）：TCP/UDP/其它协议的空闲超时；probe 流超时应**不小于 Suricata 对应 flow timeout**，避免 Suricata 还在跟踪时 probe 先拆流。具体默认值由 WP0 定，不把建议值写成已验收。
- 容量：`max_flows` 与内存字节上限；按 idle/LRU 淘汰；淘汰后下一包可重建（回程包也能重建）；不得无限增长。
- **容量耗尽默认**：新流 **fail-closed + 审计**，已有流继续；是否允许 fail-open 由配置决定，WP1 固化默认值并测试。
- **筛选器内部错误默认**：不得阻塞 capture；进入 degraded 并**全量放行副本（fail-open）+ 审计/告警**，可配置 fail-closed；默认值 WP1 固化并测试。与“容量耗尽新流 fail-closed”分开，不能混成一个策略。
- 并发：v1 单 capture 线程可无锁；健康/统计读取用原子/快照；若未来多 capture 线程，按流键分片，包路径不得持有全局锁。

## 5. 规则语义（双向，按 1A/ADR）

现有规则：`src_ip`、`dst_ip`、`dst_port`、`proto`，规则内 AND、规则间 OR；不新增 `src_port`。字段解释固定为：

- `src_ip` = 客户端 IP
- `dst_ip` = 服务端 IP
- `dst_port` = 服务端端口
- `proto` = 协议

匹配必须按 **client/server 语义做正向 + 交换五元组回程两次评估**，任一命中即允许该流：

1. 正向（客户端 → 服务端）：包源 IP ∈ `src_cidr`、包目的 IP ∈ `dst_cidr`、包目的端口 == `dst_port`、`proto` 匹配。
2. 回程（服务端 → 客户端）：包源 IP ∈ `dst_cidr`、包目的 IP ∈ `src_cidr`、包源端口 == `dst_port`、`proto` 匹配。
3. 同一 flow 的反向包直接复用首包决策；首包可以是正向或回程。

**canonical key 只用于流表身份，不能按排序后的 canonical 方向评估规则**；否则 `any`/CIDR 组合会把客户端/服务端语义弄错。`any` 字段保持通配：例如 `(any, 10.0.0.1, 443)` 同时匹配 `* → 10.0.0.1:443` 和 `10.0.0.1:443 → *`。

其他：

- 规则表为空：沿用 `default_allow_when_empty`；流表是否建用于统计由性能结论定，但不得改变放行语义。
- 全通配规则、非 IPv4、畸形包策略与现有测试一致。
- ICMP 仅 any 规则逐包放行；不做 ICMP 流表，不扩展 type/code 规则字段。
- 存量规则不改写；行为从“单向匹配”变为“命中后整条流双向放行”，这是已 Accepted 的有意变更。

## 6. 性能验证

目标：1 Gbps、目标 PPS 下不阻塞 capture；不写虚假数字。

测试方法：

- 合成流量/`tcpreplay`（CI 可做小规模；真实 1 Gbps 可在 runner 外验证，记录环境）。
- 指标：包/秒、flow 新建/命中率、平均/ p99 查表耗时、内存、淘汰/丢弃、CPU。
- 对比：无流表（现状）vs 流表；哈希冲突/最坏 key 分布。
- 内存估算：`max_flows * per_flow_bytes + table_overhead`，给公式和实测。
- 长时间运行：flow 老化、表碎片、规则热更新抖动。

## 7. 测试计划

- 单测：canonical key 正反向一致；TCP/UDP/ICMP；VLAN；分片；畸形；超时；淘汰；规则热更新。
- 集成：veth + 替身消费者，A→B/B→A 同一决策；规则变更后行为。
- 性能：小规模基准 + 记录方法；不得把本地/未跑数据写成 CI 结果。
- 回归：现有 filter/capture/dispatch 测试全绿。

## 8. WP0 退出标准

- [ ] canonical key（含 ifindex/session、VLAN）与双向规则语义按 ADR 冻结到可实现。
- [ ] 分片关联（键/缓存/fail-closed）按 ADR 落地；只留缓存大小/超时参数。
- [ ] ICMP 仅 any 规则、非 IPv4/畸形策略明确，且不产生绕过。
- [ ] 超时/容量/淘汰/deny cache/热加载语义符合 ADR；不重开已 Accepted 决策。
- [ ] 容量耗尽（新流 fail-closed）与内部错误（默认 fail-open）分开测试。
- [ ] 1 Gbps 目标下的内存/耗时估算或实测方法；不写虚假数字。
- [ ] capture 线程无阻塞分配/IO 的设计证据。
- [ ] 给出 FEAT-01 的实现清单和测试清单。

## 9. 未决问题（仅实现参数，不重开已 Accepted 决策）

1. canonical 端点的稳定排序实现（按 IP/端口字节序）与哈希函数。
2. 分片缓存大小/短窗口超时；首片未到时缓存溢出策略的审计字段。
3. 各协议 idle timeout 默认值；与 Suricata flow timeout 的对齐验证方法。
4. deny cache TTL/容量；规则热加载清空 deny cache 的并发实现。
5. 流表淘汰算法（LRU/clock）与 `max_flows`/内存上限的默认值。
6. 多 capture 线程时的流键分片方式（v1 单线程也要留接口）。
7. 1 Gbps 压测环境/工具与 p99 目标；不在 WP0 里写虚假实测值。
