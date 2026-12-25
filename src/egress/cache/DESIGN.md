# SPK-04：Kafka 故障状态机 / connector 缓存 / 磁盘水位（WP0 草案）

> 状态：WP0 设计草案，**实现细节未冻结**；行为决策以 ADR-0001 当前修订为准。
> 关联：issue #65 / ADR-0001 第 4.8、4.10.1b、4.10.2 节。
> 约束：所有构建/测试走 GitHub Actions，本地不编译。

## 1. 两个必须分开的状态

| 状态 | 判定 | 业务 | 缓存 |
| --- | --- | --- | --- |
| A. 正常 | connector 可用，Kafka 可写 | capture/Zeek/Suricata/spool/connector 正常 | 否 |
| B. connector 崩溃/不可用 | UDS 连接拒绝/断开，进程不在 | Zeek/Suricata 写有界缓存；connector 恢复后直写 + 排空 | **是** |
| C. Kafka 不可达 | connector 活着，metadata/admin 连续失败 | 停 capture/Zeek/Suricata/pcap spool；保留 connector/BFF/UI/健康/管理面 | **否** |

**禁止**把 C 判成 B，也禁止在 C 期间写缓存。C 期间接受数据缺口并审计/告警。

### 1.1 C 状态控制信号（已冻结）

仅靠“数据 UDS 断连/拒绝”无法区分 B（connector 崩溃）与 C（connector 活着但 Kafka 不可达）。v1 用数据面 `ACK/ERROR` 响应帧（#74 §4.1）+ 独立控制面双重信号，writer 不猜：

- **控制 UDS**：`/run/probe/egress/connector.ctl`（与数据 UDS 分开）。connector 启动后保持监听/订阅；状态帧为一行 JSON：`{"state":"A|C","epoch":<单调递增>,"pid":...,"boot_id":"...","updated_monotonic_ms":...,"reason":"..."}`。v1 不定义 `DRAINING` 控制状态；优雅停机用数据面 `CONNECTOR_STOPPING` 错误帧（#74 §4.1）表达，按 B 处理并写有界缓存，不得记成 C。
- **状态文件**：`/run/probe/egress/connector-state.json`，原子写（tmp+rename+fsync）；字段同上。它是排序锚点：connector 先把状态切到 C 并落盘，再发 `KAFKA_UNAVAILABLE` 错误帧，最后拒绝数据写入（数据 UDS 保持打开）。
- **数据面拒绝帧**：C 期间 connector 不关闭数据 UDS，而是对每个写入返回显式 `KAFKA_UNAVAILABLE` 错误帧（带 epoch/seq，见 #74 §4.1），不得静默接收后丢弃。writer 收到该帧即走 C，不写缓存；该帧是 C 的权威信号，控制面缺失时仍按 C。
- **心跳/TTL**：connector 每 1s 更新状态文件/控制帧；writer 超过 3 个周期未更新视为控制面失效。`pid`/`boot_id` 不匹配视为旧状态。
- **writer 判定顺序（冻结，按优先级，不得跳序）**：
  1. 收到 `KAFKA_UNAVAILABLE` 错误帧 → C；不缓存、停业务。最高优先级，覆盖“数据 UDS 可写/控制状态非 C”。
  2. 控制状态新鲜 C → C；停止写入、不缓存。若数据 UDS 仍可写，审计 `CONNECTOR_CONTRACT_VIOLATION`（C 期间本应拒绝），不得继续直写。
  3. 数据 UDS 可写且控制状态非 C（A 或缺失/过期）→ A 直写，不缓存；控制面缺失/过期只审计 `CONTROL_PLANE_DEGRADED`。
  4. 数据 UDS 写入失败/拒绝，且无 `KAFKA_UNAVAILABLE`：
     - 控制状态新鲜 A → B 缓存，审计 `CLASSIFIED_B`。
     - 控制状态新鲜 C → 已由规则 2 覆盖，按 C，不缓存。
     - 控制状态缺失/过期/不匹配 → B 缓存，审计 `STATE_UNKNOWN`。**该不可判定窗口已由用户于 2026-12-25 明确接受**：正常 Kafka 不可达必须先发 `KAFKA_UNAVAILABLE`，因此此分支只覆盖“connector 连错误帧都发不出”的 connector 故障；极端双故障（Kafka 不可达 + 控制面失效 + connector 无法发错误帧）仍可能写缓存，属于已接受的残余风险。
- **唯一缓存入口 + C 优先级**：只有“数据 UDS 写入失败/拒绝且未收到 `KAFKA_UNAVAILABLE`”才允许缓存；收到 `KAFKA_UNAVAILABLE` 或控制状态新鲜 C 时一律不缓存。数据 UDS 可写且控制非 C 时不得缓存。优先级固定为 `KAFKA_UNAVAILABLE` > 新鲜控制 C > 数据可写（A）> 数据失败后的 A/未知分类。
- **connector 义务**：Kafka 探测失败后必须先在数据面发送 `KAFKA_UNAVAILABLE`（并更新控制状态），再拒绝数据写入、保持连接打开；违反此顺序属于 connector 缺陷，由 F10 覆盖。控制面自身故障不得被当成 C。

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
- 缓存写入者：v1 由共享 egress cache writer 库写入（见 §10.3）；本文件定义接口、加密与清理要求。
- Suricata 常开 file 只允许 alert，不是全量日志；不得改变 Zeek 正常路径不落盘。

## 4. 缓存写协议（草案）

每个事件至少包含：

- `event_id`（全局唯一，去重）
- `sequence`（单 writer/stream 单调递增）
- `observed_at` / `event_type` / `stream`
- `payload`（与 UDS 帧一致的 JSON 或可转换格式）

建议：

- 分段追加，段状态固定为 `open` / `committed` / `delivered`；manifest 记录段号、字节数、事件数、`last_sequence`、状态、`key_id`、校验和。
- 写入流程：写临时文件 → fsync → rename/原子提交 → 更新 manifest；崩溃恢复只认 `committed` 段。`open` 段是“未提交段”：**不得为腾空间删除**；崩溃恢复时直接截断/丢弃（不投递、不计数为已投递）。
- **清理与满盘（冻结，解决“覆盖最旧”与“不得删除未提交段”的冲突）**：
  1. 正常清理只删 `delivered` 段（已确认投递）。
  2. 空间不足时，先删最旧的 `committed + delivered` 段。
  3. 若没有可删的已投递段，按 bounded delivery 淘汰最旧的 `committed + undelivered` 段，审计 `CACHE_EVICT_UNDELIVERED`（计数 + 最旧 `observed_at`）；这是允许的溢出丢弃，不是删除未提交段。
  4. 若只剩 `open` 段或仍无法释放空间：停止缓存写入，丢弃新事件并审计 `CACHE_DROP_NEW`；**不得删除 `open` 段，不得反压 capture**。
  5. 任何淘汰/丢弃都必须可区分、可告警，不得只报一个 `drop`。
- **缓存 at-rest 加密（v1 必选，已冻结）**：
  - 算法：AES-256-GCM；每段随机 DEK，DEK 由 KEK 以 AES-256-GCM 包装后存段头；段头另含 `key_id`/nonce；manifest 只存元数据，不存明文 payload。
  - KEK：`/xbits/etc/probe/cache-key`（root:probe 0640，32 字节）或部署注入的 KMS 包装密钥；`key_id` = KEK 的 SHA-256 前 8 字节；密钥不得进仓库/日志/镜像。
  - 目录 `0700 probe:probe`，文件 `0600`；缓存根 `/xbits/data/cache/kafka-logs-push/` 不与其他用户共享。
  - 轮换：新段用新 `key_id`；旧段排空或重加密后删旧密钥；支持 active/previous 两把 KEK。
  - 密钥不可用：**禁止明文降级**；缓存关闭、健康报 `cache_unavailable`、审计并按 bounded delivery 丢新事件；B 状态“尽力不丢”承诺同时失效并明示。
- **Kafka 传输保护（v1 必选，已冻结）**：`security.protocol=SASL_SSL`（或 mTLS），TLS 1.2+（优先 1.3），校验 CA 与主机名；SASL/SCRAM-SHA-512 或 mTLS；topic ACL 仅授予 `probe.zeek.v1`、`probe.suricata.alert.v1` 的 Write/Describe；retention/删除策略必须显式配置并写入验收，不得留空或无限期。缓存与 Kafka 的保护方案一起评审，不能只加密一边。

## 5. 磁盘预算与降级

已拍板口径：

- 缓存与 pcap spool **同盘**。
- 20% 是整盘 cache 上限，**不是安全余量**。
- 总预算 = pcap spool + egress cache + OS 预留 < combined watermark。
- 同盘会互相挤占；必须定义谁先降级/丢弃并分开审计。

**设计默认（WP0 可调）**：

1. 保 capture（绝不因磁盘反压收包）。
2. pcap spool 优先保留；spool 自身按段轮转/删最旧。
3. egress cache 可丢；按 §4 先淘汰已投递/已提交段，再 `CACHE_DROP_NEW`，审计/告警分开。
4. OS 预留不得被侵蚀。

WP0 需给出：

- combined watermark 具体值/计算公式（按盘容量、写入速率、15 分钟 spool 估算）。
- spool/cache 各自上限与触发顺序。
- 淘汰/丢弃的审计字段（状态、段号、事件数、最旧 `observed_at`、`CLASSIFIED_B`/`STATE_UNKNOWN`/`CACHE_DROP_NEW`）。
- 与 spool 切段丢弃的区分（不能只报一个“drop”）。

## 6. 恢复顺序与去重

- connector 恢复：先健康检查，再直写新数据；同时按 sequence 排空旧缓存。
- 允许新数据先于旧缓存到达 Kafka 时，消费端必须能按 `event_id` 去重、按 `observed_at`/sequence 处理乱序；probe 不承诺全局有序。
- 排空失败：默认保留缓存、重试；**仅磁盘满时**按 §4 的 bounded delivery 淘汰 `committed + undelivered` 段，必须审计 `CACHE_EVICT_UNDELIVERED`；正常排空失败不得删除未确认投递的事件。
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
| F6 | 缓存盘满 | 按顺序淘汰：已投递 → 已提交未投递（审计）→ `CACHE_DROP_NEW`；`open` 段不删；capture 不被反压 |
| F7 | 缓存写失败/只读 | 停止缓存、上报；不崩溃 |
| F8 | 崩溃恢复（manifest 半写） | 只恢复 `committed` 段；`open` 段截断丢弃、不投递；无重复/损坏 |
| F9 | 同盘 spool 挤占 | 按默认顺序降级；审计分开 |
| F10 | Kafka 不可达但 connector 活着 | 控制面先发 C，数据面返回 `KAFKA_UNAVAILABLE`；writer 不写缓存，停业务 |
| F11 | 控制面缺失/过期，数据 UDS 拒绝且无 `KAFKA_UNAVAILABLE` | 归 B 缓存并审计 `STATE_UNKNOWN`（用户已接受该窗口）；不得误报 C |
| F12 | 控制面缺失/过期，数据 UDS 仍可写 | 继续直写、不缓存，审计 `CONTROL_PLANE_DEGRADED` |
| F13 | 控制面缺失/过期，数据 UDS 拒绝但先收到 `KAFKA_UNAVAILABLE` | 按 C，不缓存；错误帧优先于控制面缺失 |
| F14 | connector 优雅停机（`CONNECTOR_STOPPING`） | 按 B 有界缓存，不误判 C |
| F15 | 缓存密钥缺失/错误 | 禁止明文降级；`cache_unavailable`；丢新事件并审计 |

## 9. WP0 退出标准

- [ ] 三状态判定条件、阈值、恢复条件可测试。
- [ ] C 期间不写缓存有测试/证据（F4/F10）。
- [ ] 控制 UDS/状态文件/拒绝帧契约可执行；B/C 误判有测试（F10/F11/F12/F13/F14）。
- [ ] 未知态归 B 的不可判定窗口有用户决策记录（2026-12-25 已接受），且 F11 覆盖。
- [ ] 数据面 `KAFKA_UNAVAILABLE`/`CONNECTOR_STOPPING` 响应帧与 #74 §4.1 协议一致，跨 PR 无冲突。
- [ ] 缓存格式/manifest/原子写/fsync/清理明确。
- [ ] 满盘淘汰顺序与 `open` 段保护有测试（F6/F8）。
- [ ] 缓存 AES-256-GCM、密钥管理/轮换、目录/文件权限与 Kafka TLS/SASL/ACL/retention 是 v1 交付与验收项（F15），不留“是否加密”待定。
- [ ] 磁盘预算公式和降级顺序明确；数值可实测。
- [ ] 恢复乱序/重复/去重方案明确。
- [ ] 审计/健康字段可供 BFF 使用。
- [ ] 未验证项不得写成已验收。

## 10. 实现参数（不改变已冻结行为）

1. connector 崩溃检测：egress writer 对缓存判定负责（§1.1）；supervisor/控制器只负责进程重启与健康上报，不替代 writer 的 B/C 判定。
2. C 期间数据面：connector 保持数据 UDS 打开，返回显式 `KAFKA_UNAVAILABLE` 拒绝帧，不静默接收。
3. 缓存写入者：v1 由共享 egress cache writer 库写入；Zeek writer 与 Suricata EVE reader 复用同一实现，不引入独立 relay 进程。
4. `event_id` 生成：见 OCSF 契约 §9（ULID/UUIDv7 待定），cache 只消费不生成。
5. combined watermark 的具体数值/公式：WP0 按盘容量、写入速率、15 分钟 spool 估算实测，不改变“保 capture、spool 优先、cache 可丢”的顺序。
