# SPK-04：Kafka 故障状态机 / connector 缓存 / 磁盘水位（WP0 草案）

> 状态：WP0 设计草案，**实现细节未冻结**；行为决策以 ADR 第十三次修订为准。
> 关联：issue #65 / ADR-0001 第 4.8、4.10.1b、4.10.2 节。
> 约束：所有构建/测试走 GitHub Actions，本地不编译。

## 1. 两个必须分开的状态

| 状态 | 判定 | 业务 | 缓存 |
| --- | --- | --- | --- |
| A. 正常 | connector 可用，Kafka 可写 | capture/Zeek/Suricata/spool/connector 正常 | 否 |
| B. connector 崩溃/不可用 | UDS 连接拒绝/断开，进程不在 | Zeek/Suricata 写有界缓存；connector 恢复后直写 + 排空 | **是** |
| C. Kafka 不可达 | connector 活着，metadata/admin 连续失败 | 停 capture/Zeek/Suricata/pcap spool；保留 connector/BFF/UI/健康/管理面 | **否** |

**禁止**把 C 判成 B，也禁止在 C 期间写缓存。C 期间接受数据缺口并审计/告警。

## 2. 阈值与恢复（已拍板）

- 失败：连续失败 **6 次或 5 分钟**（可配置）→ 进入 C，停业务。
- 恢复：metadata/admin 连续成功 **3 次且稳定 30 秒**（可配置）→ 自动拉起业务。
- 探活使用 Kafka metadata/admin，不依赖 producer 是否有消息。
- 拉起实现（systemd/supervisor/独立 controller）、权限、防抖、重启顺序由 probe 团队设计；未设计/测试前不得验收“自动停/自动拉起”。

## 3. 缓存适用范围

- 仅 connector 进程崩溃/不可用。
- 路径：`/xbits/data/cache/kafka-logs-push/`
  - `zeek/<stream>/`
  - `suricata/alerts/`
- 只保留待投递事件，不是查询库；投递后删除。
- 缓存写入者（Zeek writer 直接写 vs local relay）在 SPK-01/本 spike 中定；本文件只定义接口要求。
- Suricata 常开 file 只允许 alert，不是全量日志；不得改变 Zeek 正常路径不落盘。

## 4. 缓存写协议（草案）

每个事件至少包含：

- `event_id`（全局唯一，去重）
- `sequence`（单 writer/stream 单调递增）
- `observed_at` / `event_type` / `stream`
- `payload`（与 UDS 帧一致的 JSON 或可转换格式）

建议：

- 一事件一文件或分段追加；必须有 manifest 记录已提交段/最后 sequence。
- 写入流程：写临时文件 → fsync → rename/原子提交 → 更新 manifest；崩溃恢复只认已提交段。
- 权限最小化；**v1 必须给出缓存权限/加密方案**（算法、密钥管理、轮换、目录 ACL 在 WP7/部署设计定），不得留成“是否加密待定”。PII 明文保留不等于无保护落盘。
- Kafka 侧同样必须在 v1 定义 TLS/SASL、topic ACL、保留/删除策略；缓存与 Kafka 的保护方案一起评审，不能只加密一边。
- 清理：投递成功后删除；超过上限覆盖最旧并审计；不得删除未提交段。
- 缓存满：默认覆盖最旧 + 审计/告警；不得静默丢。

## 5. 磁盘预算与降级

已拍板口径：

- 缓存与 pcap spool **同盘**。
- 20% 是整盘 cache 上限，**不是安全余量**。
- 总预算 = pcap spool + egress cache + OS 预留 < combined watermark。
- 同盘会互相挤占；必须定义谁先降级/丢弃并分开审计。

**设计默认（WP0 可调）**：

1. 保 capture（绝不因磁盘反压收包）。
2. pcap spool 优先保留；spool 自身按段轮转/删最旧。
3. egress cache 可丢；丢最旧并审计/告警。
4. OS 预留不得被侵蚀。

WP0 需给出：

- combined watermark 具体值/计算公式（按盘容量、写入速率、15 分钟 spool 估算）。
- spool/cache 各自上限与触发顺序。
- 缓存满覆盖最旧的审计字段。
- 与 spool 切段丢弃的区分（不能只报一个“drop”）。

## 6. 恢复顺序与去重

- connector 恢复：先健康检查，再直写新数据；同时按 sequence 排空旧缓存。
- 允许新数据先于旧缓存到达 Kafka 时，消费端必须能按 `event_id` 去重、按 `observed_at`/sequence 处理乱序；probe 不承诺全局有序。
- 排空失败：保留缓存、重试；不得删除未确认投递的事件。
- **仅 connector 崩溃缓存路径**：在缓存保留期内，已缓存且未超过投递窗口的事件尽力不丢（bounded at-least-once）；允许重复投递优先于丢失，但不得写成端到端绝对 at-least-once。
- **Kafka 不可达路径不承诺**：按已拍板停业务、不缓存、不补送，接受数据缺口并审计；不得把“at-least-once”套到该路径。
- 整体是 **bounded delivery**：producer delivery report 只是 broker ack，不等于分析平台消费；队列满/缓存溢出/超时允许丢弃并审计。
- 缓存与直写的切换点必须有 watermark/checkpoint，避免同一事件重复写两份。

## 7. 审计/健康

- 字段：状态 A/B/C、连续失败次数、最近错误（脱敏）、缓存字节/事件数、最旧事件时间、丢弃/覆盖计数、排空进度、watermark。
- BFF 只展示系统健康；不做安全告警内容（D12）。
- 日志限频；状态变化必须记录，不能每轮刷屏。
- 任何“停止采集/停止转发”必须可由健康接口和审计日志解释。

## 8. 测试矩阵

| 编号 | 场景 | 期望 |
| --- | --- | --- |
| F1 | connector 正常 | 不写缓存 |
| F2 | 杀 connector | writer 进入 B，缓存有界写入 |
| F3 | connector 恢复 | 直写 + 排空；无未提交删除 |
| F4 | Kafka 不可达（connector 活） | 进入 C；停 capture/Zeek/Suricata/spool；**不写缓存** |
| F5 | Kafka 恢复 | 3 次/30 秒后自动拉起；顺序/健康正确 |
| F6 | 缓存盘满 | 覆盖最旧/审计；capture 不被反压 |
| F7 | 缓存写失败/只读 | 停止缓存、上报；不崩溃 |
| F8 | 崩溃恢复（manifest 半写） | 只恢复已提交段；无重复/损坏 |
| F9 | 同盘 spool 挤占 | 按默认顺序降级；审计分开 |

## 9. WP0 退出标准

- [ ] 三状态判定条件、阈值、恢复条件可测试。
- [ ] C 期间不写缓存有测试/证据。
- [ ] 缓存格式/manifest/原子写/fsync/清理明确。
- [ ] 缓存权限/加密方案与 Kafka TLS/SASL/ACL/保留删除在 v1 定义，不留“是否加密”待定。
- [ ] 磁盘预算公式和降级顺序明确；数值可实测。
- [ ] 恢复乱序/重复/去重方案明确。
- [ ] 审计/健康字段可供 BFF 使用。
- [ ] 未验证项不得写成已验收。

## 10. 未决问题

1. connector 崩溃检测由谁做：writer 连接失败、supervisor、还是 probe 控制器？
2. Kafka 不可达时 connector 是否继续接受 UDS 写入？若接受但不投递，会误触发缓存；需要明确拒绝/背压信号。
3. 缓存写入者是 writer 还是 relay？两者事务边界？
4. `event_id` 谁生成？Zeek 侧、connector 侧还是 probe 控制器？
5. combined watermark 是按整盘百分比还是绝对字节？不同盘容量如何配置？
6. 缓存加密/权限的具体实现与密钥管理（v1 必须给出方案；算法/密钥轮换在 WP7 定，不是“是否加密”待定）。
