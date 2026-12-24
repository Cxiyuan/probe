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

## 3. 流 key（草案）

canonical 5-tuple：

```text
(src_ip, dst_ip, src_port, dst_port, protocol)
```

- 对每个包解析两个方向；按确定性顺序归一化（例如按 IP/端口排序，或固定“较小端为 src”），使 A→B 与 B→A 映射到同一 key。
- ICMP/无端口协议：`src_port=dst_port=0`，用 type/code 作为扩展（是否纳入 key 由 WP0 定）；不得把不同 ICMP 流误合并。
- VLAN：单层 802.1Q 沿用现有解析；QinQ/非 IPv4 按现有策略。
- 分片：首片可解析端口；非首片不能解析端口。候选策略：
  - A. 非首片丢弃（最保守，可能影响大包）；
  - B. 用 IP-only 伪流（可能误合并）；
  - C. 分片重组（v1 不做）。
  WP0 必须选一个并说明对 Zeek/Suricata 的影响；不能“读不懂就放行”。
- 畸形 IPv4：不建流、不命中（沿用现有 `kMalformedIpv4` 策略）。

## 4. 流表与生命周期

- 每个 flow 保存：key、首次/最后时间、方向状态、规则快照 generation、决策（allow/deny）、计数。
- 首包：按当前规则快照决策；反向包：先查表，命中则复用决策；不重复跑规则。
- 超时（建议默认，WP0 实测/可配置）：
  - TCP：300 秒（长连接可续期；FIN/RST 后可缩短）
  - UDP：30 秒
  - ICMP：30 秒
  - 非 TCP/UDP：按协议/配置
- 规则热更新：快照 generation 变化后，旧流在下个包重新决策或整体失效；不能继续用旧 allow 绕过新规则。
- 容量：最大 flow 数、每流内存、全局内存上限；满时淘汰（LRU/clock），淘汰必须审计；不得无限增长。
- 并发：v1 单 capture 线程可无锁；健康/统计读取用原子/快照。若未来多 worker，需分片锁，不能全局大锁。

## 5. 规则语义（双向）

现有规则：`src_ip`、`dst_ip`、`dst_port`、`proto`，规则内 AND、规则间 OR。双向筛选建议：

1. 解析包的真实方向字段。
2. 生成 canonical key；用 canonical 方向评估规则（或对正/反两个方向各评估一次，任一命中即 allow）。
3. 同一 flow 的反向包直接复用首包决策。

必须明确：

- 规则 `src_ip=A, dst_ip=B, dst_port=443` 是否意味着 B→A 也放行？按“流级双向”语义应为是；需在契约/文档写清。
- 只有源端口/目的端口单边规则时，反向匹配如何映射；不能把源端口当目的端口误匹配。
- 规则表为空：沿用 `default_allow_when_empty`，但流表仍可建（用于统计）或不建（性能）；需定。
- 全通配规则、非 IPv4、畸形包策略与现有测试保持一致。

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

- [ ] canonical key/双向规则语义冻结到可实现。
- [ ] 分片/ICMP/非 IPv4/畸形策略明确，且不产生绕过。
- [ ] 超时/容量/淘汰/规则热更新策略明确。
- [ ] 1 Gbps 目标下的内存/耗时估算或实测方法；不写虚假数字。
- [ ] capture 线程无阻塞分配/IO 的设计证据。
- [ ] 给出 FEAT-01 的实现清单和测试清单。

## 9. 未决问题

1. canonical 排序按 IP 还是按“首包方向 + 反向标志”？前者稳定，后者保留方向语义。
2. 规则评估用 canonical 方向还是正/反两次？两者对 `src_ip/dst_ip` 语义不同，需一次定死。
3. 非首分片丢包是否可接受？Zeek/Suricata 对丢分片的行为？
4. ICMP type/code 是否进 key？ping/tracert 多流如何区分？
5. 流表满时淘汰 allow 还是 deny？淘汰后下一包重建，是否会造成短时绕过？
6. 规则热更新时是否清空全表？清空会丢统计/短时重建，需权衡。
