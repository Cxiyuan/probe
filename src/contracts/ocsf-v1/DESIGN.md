# SPK-03：probe-owned provisional OCSF 1.10.0 契约（WP0 草案）

> 状态：WP0 草案，**未冻结**。OCSF 版本 pin 1.10.0，probe 代管 provisional 契约；平台后续按 contract version 问询/适配。
> 关联：issue #64 / ADR-0001 第 4.7–4.10 节。
> 约束：所有构建/测试走 GitHub Actions，本地不编译。

## 1. 目标与边界

v1 只冻结稳定核心，不猜完整平台映射：

- Network Activity
- HTTP Activity
- DNS Activity
- Detection Finding（Suricata alert）
- raw fallback + 命名空间化扩展字段

不在本契约内：平台专用 class/profile、Oracle TNS / Elasticsearch 语义解析（WP10/WP11）、平台消费端 UI、跨层关联。平台层当前 Deferred，v1 只验收到 mock Kafka + 本契约 validator。

## 2. 版本与 owner

| 项 | 值 |
| --- | --- |
| schema family | OCSF |
| pinned version | **1.10.0** |
| owner（provisional） | probe 团队代管 |
| 平台 owner | 平台启动后确认；变更走 contract version |
| 兼容策略 | 见第 7 节；不得静默破坏 v1 字段 |

OCSF 1.10.0 的具体 `class_uid`、profile、字段可选性以官方发布物为准；实现时必须查表/生成，不在本草案里猜 UID。

## 3. Topic / key / envelope

### Topic

- `probe.zeek.v1`：Zeek 全量协议日志（不含 notice.log）。
- `probe.suricata.alert.v1`：Suricata EVE alert。

### Partition key

优先级：

1. `community_id`（非空）
2. `probe_id + event_id`
3. 空键（轮询分区；需在契约中说明顺序影响）

同一流事件尽量同 key；`community_id` 缺失时允许 fallback，不伪造。

### Topic → source / event_type

topic 与 envelope 字段必须一一对应，connector 不靠猜：

| topic | `source` | `event_type` | 说明 |
| --- | --- | --- | --- |
| `probe.zeek.v1` | `zeek` | `zeek.<stream>`（如 `zeek.conn`/`zeek.dns`/`zeek.http`/`zeek.ssl`/`zeek.files`） | stream 名来自 Zeek writer；不输出 notice.log |
| `probe.suricata.alert.v1` | `suricata` | `suricata.alert` | 仅 EVE alert |

- `event_version` 与契约版本分开：事件结构版本固定 `1.0.0` 起；契约版本见第 7 节。
- 新增 stream 必须先在契约中登记 `event_type`，不得让 connector 动态拼接未登记值。
- topic 不放进事件体；由 connector 按 source/event_type 选择。

### Envelope（草案）

```json
{
  "probe_id": "probe-01",
  "source": "zeek",
  "event_type": "zeek.conn",
  "event_version": "1.0.0",
  "event_id": "01J...",
  "observed_at": "2026-12-25T12:34:56.789Z",
  "community_id": "1:abcdef...",
  "zeek_uid": "C...",
  "flow_id": "probe-flow-...",
  "payload": { },
  "raw": null
}
```

- `source`：`zeek` 或 `suricata`，与 topic/event_type 按上表一致；不是从 topic 名反推。
- `event_id`：全局唯一、可去重；生成方式（ULID/UUIDv7/其他）在实现前定。
- `observed_at`：RFC3339 UTC，毫秒或微秒精度固定一种。
- `payload`：OCSF event；映射不完整/失败时可为 null，原始字段放 `raw`。
- `raw`：原始字段保留对象或 null；不得与 `payload` 重复堆同一字段；体积上限/截断策略在 WP0 定。
- envelope 与 OCSF `metadata` 的字段归属必须二选一，避免重复；`source`/`event_type`/`event_version`/`event_id`/`observed_at`/`probe_id` 的归属在契约内一次定死。
- 不把 Kafka topic/partition 放进事件体；由 connector 决定。

## 4. 映射（v1 核心）

| 来源 | OCSF class | 说明 |
| --- | --- | --- |
| Zeek `conn.log` | Network Activity | 五元组/字节/包/时长/社区 ID |
| Zeek `http.log` | HTTP Activity | 仅明文 HTTP；HTTPS 不承诺 body/auth |
| Zeek `dns.log` | DNS Activity | 查询/响应/rcode |
| Zeek `ssl.log` | Network Activity（TLS 扩展） | SNI/证书/版本；不解密 |
| Zeek `files.log` | Network Activity（file 扩展） | 哈希/MIME/文件名；PII 需策略 |
| Suricata EVE alert | Detection Finding | severity/signature/flow_id/community_id |
| 未知/未映射 | raw fallback | 保留原始字段 + 命名空间扩展，不静默丢弃 |

- Oracle/ES 仅保留命名空间化扩展位；WP10/WP11 完成前不得声称已支持。
- `notice.log` 不输出；Zeek 不做告警判断。
- HTTP v1 仅明文；验收文案必须写“HTTPS 不承诺 body/auth”。

## 5. 未知字段与扩展

- 已知但 OCSF 无位置的字段：放入 `unmapped` 或 `probe.ext.*` 命名空间；不得覆盖 OCSF 标准字段。
- 未知来源：保留 raw payload + `raw` 标记；validator 不因未知字段失败，但必须可审计。
- 扩展字段命名：`probe.<domain>.<field>`；版本化；禁止平台专用字段硬编码进核心。
- PII：明文保留不等于无保护落盘；**v1 必须给出 Kafka TLS/SASL、topic ACL、缓存权限/加密、保留/删除方案**；具体实现与密钥管理在 WP7/SPK-04 定，不得留成“是否加密待定”。

## 6. 交付物

- JSON Schema / OCSF profile（以 1.10.0 为基线，probe 扩展单独文件）。
- 字段映射文档（本文件扩展为正式表）。
- 示例事件：conn/dns/http/ssl/files/alert 各至少一条。
- topic/key/分区约定。
- 版本/兼容策略。
- mock consumer + fixture。
- CI contract tests：schema 校验、必填字段、枚举、时间格式、未知字段策略。

## 7. 版本/兼容

- v1 契约版本独立于 probe 二进制版本；建议 `contract_version: 1.0.0`。
- 新增可选字段：minor；删除/改语义/改类型：major。
- 平台适配按 contract version 问询；probe 不因平台未启动而冻结完整映射。
- 任何 breaking change 必须更新示例、validator、mock consumer 和 release notes。

## 8. 验收

- [ ] OCSF pin 1.10.0、class/profile、字段可选性有官方依据。
- [ ] 核心 class 的映射/示例/validator 齐全。
- [ ] envelope 与 `metadata` 关系明确，无重复字段。
- [ ] topic/key/分区规则可执行；空键影响有说明。
- [ ] envelope 含 `source`/`raw`；topic→source/event_type 映射表写死，新增 stream 必须先登记。
- [ ] 缓存权限/加密/Kafka TLS/SASL/ACL/保留删除是 v1 必选项，不是可选。
- [ ] 未知字段/扩展/PII 策略明确。
- [ ] CI contract tests 可重复；不声称平台端到端交付。

## 9. 未决问题

1. OCSF 1.10.0 的 Network/HTTP/DNS Activity 与 Detection Finding 具体 profile 选哪个？
2. `event_id` 生成算法与唯一性边界（单 probe / 多 probe）？
3. envelope 包 OCSF event，还是把 probe 字段放进 OCSF `metadata`？需一次定死。
4. Zeek `ssl.log`/`files.log` 放 Network Activity 扩展还是独立 class？避免过度映射。
5. 空分区键是否可接受？平台消费顺序要求未知。
6. 原始日志字段大小上限/截断策略；避免 Kafka 消息过大。
