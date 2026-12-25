# SPK-03：probe-owned provisional OCSF 1.10.0 契约（WP0 草案）

> 状态：WP0 草案；本文的 class/字段决策是本轮 probe-owned provisional 决策，整体仍待平台确认、未最终冻结。OCSF 版本 pin 1.10.0；平台后续按 contract version 问询/适配。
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

**范围提醒：WP10/WP11 仍属 v1 范围**（独立里程碑、不阻塞 A+B 核心切片、不得从 v1 删除）；本文只覆盖核心 provisional 契约，不实现 Oracle/ES 解析器，也不把 v1 读成只有 A+B。

## 2. 版本与 owner

| 项 | 值 |
| --- | --- |
| schema family | OCSF |
| pinned version | **1.10.0** |
| owner（provisional） | probe 团队代管 |
| 平台 owner | 平台启动后确认；变更走 contract version |
| 兼容策略 | 见第 7 节；不得静默破坏 v1 字段 |

### 2.1 本契约 pin 的 class/profile

v1 使用 OCSF 基类（不启用 optional profile），`class_uid/category_uid/type_uid` 按 OCSF 1.10.0 规则固定如下；validator 必须校验这些值，不得由 connector 运行时猜：

| event_type | class_name | class_uid | category_uid | type_uid | activity_id |
| --- | --- | ---: | ---: | ---: | ---: |
| `zeek.conn` | Network Activity | 4001 | 4 | 400100 | 0 (Unknown) |
| `zeek.http` | HTTP Activity | 4002 | 4 | 400200 | 0 (Unknown) |
| `zeek.dns` | DNS Activity | 4003 | 4 | 400300 | 0 (Unknown) |
| `zeek.ssl` | Network Activity | 4001 | 4 | 400100 | 0 (Unknown) |
| `zeek.files` | Network Activity | 4001 | 4 | 400100 | 0 (Unknown) |
| `suricata.alert` | Detection Finding | 2004 | 2 | 200400 | 0 (Unknown) |

- `activity_id=0` 是 v1 的显式 provisional 选择；未来要区分 Open/Close/Traffic/Request/Response 等，必须升契约版本，不得静默改 `type_uid`。
- `category_name` 固定：Network Activity 类为 `Network Activity`；Detection Finding 为 `Findings`。`class_name` 按上表。
- `metadata.version` 固定 `"1.10.0"`；`metadata.product.name="probe"`；`metadata.product.vendor_name="probe"`；`metadata.profiles=[]`。
- `severity_id`：Network/HTTP/DNS 为 0 (Unknown)；Detection Finding 按 Suricata severity 映射 1–5，未知为 0。
- `zeek.files` 使用 Network Activity，但 `files.log` 不是单流日志：`tx_hosts`/`rx_hosts` 是多值集合，没有唯一五元组。v1 用首个 `tx_hosts`/`rx_hosts` 作代表性 `src_endpoint`/`dst_endpoint`，`initiator_id=0`（Unknown，表示不主张发起方/响应方），完整集合放 `probe.file.tx_hosts/rx_hosts`；`connection_info.protocol_num` 对该 event_type 豁免（解析到唯一 `conn_uids` 协议时才填）。不得把代表性端点当成精确流身份；不使用 deprecated 的 `is_src_dst_assignment_known`。
- 具体字段可选性以 OCSF 1.10.0 class schema 为准；但**本契约列出的必填字段是下限**，validator 必须拒绝缺失（`zeek.files` 的上述豁免除外，按 event_type 单独校验）。
- Detection Finding 固定 `metadata.profiles=[]`，v1 **不启用 Security Control profile**；不承诺 `attacks`、`security_control` 等 profile 字段。平台若需要，必须升契约版本并显式启用 profile。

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

- 空键只允许在 `community_id` 与 `probe_id + event_id` 都不可用时使用；此时按轮询分区，**不保证流内顺序**，消费端按 `observed_at`/`event_id` 处理乱序。平台若要求严格顺序，必须提供 `community_id`，或由平台侧接受乱序。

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
- `observed_at`：RFC3339 UTC，**固定毫秒精度**（与 `payload.time` 的 epoch ms 一致）。
- `payload`：OCSF event；映射不完整/失败时可为 null，此时 `raw` 必须非空；validator 拒绝 `payload=null && raw=null`。
- `raw`：原始字段保留对象或 null；不得与 `payload` 重复堆同一字段；体积上限/截断策略在 WP0 定。
- **envelope vs OCSF `metadata`（已冻结）**：envelope 包 OCSF event。`probe_id`/`source`/`event_type`/`event_version`/`event_id`/`observed_at`/`community_id`/`zeek_uid`/`flow_id` 只在 envelope；`payload.metadata` 只放 OCSF 必需的 `version`/`product`/`profiles`，不重复 `probe_id`/`event_id`。`observed_at` 是时间真源，`payload.time` 必须等于它的 epoch 毫秒；`community_id` 不写入 `connection_info`，避免双份。
- 不把 Kafka topic/partition 放进事件体；由 connector 决定。

### 3.1 必填字段（envelope + payload）

envelope 必填：`probe_id`、`source`、`event_type`、`event_version`、`event_id`、`observed_at`、`payload`；`community_id`/`zeek_uid`/`flow_id`/`raw` 可为 null，但键必须存在（便于消费端稳定解析）。

payload 公共必填（所有 class）：`class_uid`、`class_name`、`category_uid`、`category_name`、`type_uid`、`activity_id`、`severity_id`、`time`、`metadata.version`、`metadata.product.name`、`metadata.product.vendor_name`、`metadata.profiles`。

validator 分支规则（冻结）：先判定 `payload`。`payload=null` → 跳过全部 payload/class 必填检查，仅要求 `raw` 非空且为 JSON object；`payload!=null` → 校验上述公共必填与对应 class 追加必填。不得用 class 必填去拒绝合法的 raw fallback。

按 class 追加：

| class | 追加必填 | 说明 |
| --- | --- | --- |
| Network Activity | `src_endpoint.ip`、`dst_endpoint.ip`、`connection_info.protocol_num` | 端口未知时可为 null；conn 用 `traffic.bytes/packets`。`zeek.files` 例外：OCSF 要求 src/dst 至少一个，取代表性主机并置 `initiator_id=0`（Unknown）；`protocol_num` 可空，完整多值主机放 `probe.file.*` |
| HTTP Activity | `src_endpoint.ip`、`dst_endpoint.ip`、`http_request.http_method`、`http_request.url.url_string` | 响应日志追加 `http_response.code`；body/敏感头放 `probe.http.*` |
| DNS Activity | `src_endpoint.ip`、`dst_endpoint.ip`、`query.hostname`、`query.type`、`rcode` | 响应 answers 放 `answers` |
| Detection Finding | `finding_info.uid`、`finding_info.title`、`severity_id` | Suricata sid/rev/signature 放 `probe.suricata.*`；端点可选 |

## 4. 映射（v1 核心）

### 4.1 字段映射

所有 Zeek 流统一时间映射：`ts` → envelope `observed_at`（RFC3339 UTC，毫秒精度）；`payload.time` = `observed_at` 的 epoch 毫秒。`conn.log` 另映射 `start_time=ts`、`end_time=ts+duration`；HTTP/DNS/SSL/files 只要求 `payload.time`，不重复造 `start_time`。

下表是 v1 的实现下限；OCSF 没有稳定位置的字段统一放 `probe.*` 命名空间，不硬塞标准字段。字段名以 OCSF 1.10.0 class schema 为准，validator 必须校验。

**Zeek `conn.log` → Network Activity**

| Zeek 字段 | 目标路径 |
| --- | --- |
| `id.orig_h` / `id.orig_p` | `src_endpoint.ip` / `src_endpoint.port` |
| `id.resp_h` / `id.resp_p` | `dst_endpoint.ip` / `dst_endpoint.port` |
| `proto` | `connection_info.protocol_num`（tcp=6, udp=17） |
| `orig_bytes` + `resp_bytes` | `traffic.bytes`；分方向放 `probe.zeek.orig_bytes`/`resp_bytes` |
| `orig_pkts` + `resp_pkts` | `traffic.packets`；分方向放 `probe.zeek.orig_pkts`/`resp_pkts` |
| `ts` / `ts + duration` | `start_time` / `end_time`（epoch ms）；`duration` 放 `probe.zeek.duration` |
| `community_id` / `uid` | envelope `community_id` / `zeek_uid`，不写进 payload |

**Zeek `http.log` → HTTP Activity**

| Zeek 字段 | 目标路径 |
| --- | --- |
| `method` | `http_request.http_method` |
| `host` + `uri` | `http_request.url.url_string`；`host` 另放 `http_request.url.hostname` |
| `user_agent` / `referrer` | `http_request.user_agent` / `http_request.referrer` |
| 全 headers | `http_request.headers`（数组）；敏感头按 `probe.http.*` 脱敏策略 |
| 请求 body | `probe.http.request_body`（OCSF 无稳定 body 字段时） |
| `status_code` / `resp_body_len` | `http_response.code` / `http_response.length` |
| 响应 body / MIME | `probe.http.response_body` / `probe.http.response_mime_type` |
| 端点/社区 ID | `src_endpoint`/`dst_endpoint`；`community_id` 只放 envelope |

**Zeek `dns.log` → DNS Activity**

| Zeek 字段 | 目标路径 |
| --- | --- |
| `query` / `qtype` | `query.hostname` / `query.type` |
| `rcode` | `rcode` |
| `answers` / `TTLs` | `answers`（每条 `answers[].rdata`/`answers[].ttl`） |
| `id.orig_h` / `id.resp_h` | `src_endpoint.ip` / `dst_endpoint.ip` |

**Zeek `ssl.log` → Network Activity（标准 `tls` + `probe.tls.*`）**

| Zeek 字段 | 目标路径 |
| --- | --- |
| `server_name` | `tls.sni` |
| `version` / `cipher` | `tls.version` / `tls.cipher` |
| `subject` / `issuer` | `tls.certificate.subject` / `tls.certificate.issuer` |
| `ja3` / `ja3s`（如有） | `tls.ja3_hash` / `tls.ja3s_hash` |
| `validation_status` | `probe.tls.validation_status`（OCSF 无稳定字段） |
| `id.orig_h` / `id.orig_p` | `src_endpoint.ip` / `src_endpoint.port` |
| `id.resp_h` / `id.resp_p` | `dst_endpoint.ip` / `dst_endpoint.port` |
| （无 `proto` 字段） | `connection_info.protocol_num=6`（TLS 固定 TCP） |

- 标准 `tls` 对象能放的字段不得再放 `probe.tls.*`；`probe.tls.*` 只留 OCSF 无位置字段（如 `validation_status`）。

**Zeek `files.log` → Network Activity + `probe.file.*`**

| Zeek 字段 | 目标路径 |
| --- | --- |
| `fuid` / `filename` | `probe.file.fuid` / `probe.file.name` |
| `mime_type` / `total_bytes` | `probe.file.mime_type` / `probe.file.size` |
| `md5` / `sha1` / `sha256` | `probe.file.hashes.md5` / `sha1` / `sha256` |
| `tx_hosts` / `rx_hosts` | `probe.file.tx_hosts` / `rx_hosts`（完整数组） |
| `conn_uids` | `probe.file.conn_uids`；若能解析到唯一连接，补 `src_endpoint`/`dst_endpoint`/`connection_info.protocol_num` |
| `tx_hosts[0]` / `rx_hosts[0]` | `src_endpoint.ip` / `dst_endpoint.ip`（代表性兜底，`initiator_id=0`） |

- `files.log` 没有单一路径五元组，`tx_hosts`/`rx_hosts` 是多值；上述端点是 OCSF `network` 基类“至少一个端点”的兜底，不代表精确流。完整主机集合必须保留在 `probe.file.tx_hosts/rx_hosts`，不得只留代表值。

**Suricata EVE alert → Detection Finding**

| EVE 字段 | 目标路径 |
| --- | --- |
| `alert.signature` | `finding_info.title` |
| `alert.signature_id` / `alert.rev` | `probe.suricata.signature_id` / `probe.suricata.rev` |
| `alert.severity` | `severity_id`（1–5，未知 0） |
| `alert.category` / `alert.action` | `probe.suricata.category` / `probe.suricata.action` |
| `flow_id` / `community_id` | envelope `flow_id` / `community_id` |
| `src_ip`/`src_port`、`dest_ip`/`dest_port` | `src_endpoint` / `dst_endpoint` |
| `timestamp` | envelope `observed_at`；payload `time` 同值 |
| `payload` | `probe.suricata.payload`（大小/敏感策略） |

- Oracle/ES 仅保留 `probe.oracle.*` / `probe.es.*` 扩展位；WP10/WP11 完成前不得声称已支持。
- `notice.log` 不输出；Zeek 不做告警判断。
- HTTP v1 仅明文；验收文案必须写“HTTPS 不承诺 body/auth”。

### 4.2 示例事件（provisional）

以下示例只展示契约形状；完整 validator fixture 由 FEAT-05 落地。

```json
{
  "probe_id": "probe-01",
  "source": "zeek",
  "event_type": "zeek.conn",
  "event_version": "1.0.0",
  "event_id": "01J00000000000000000000000",
  "observed_at": "2026-12-25T12:34:56.789Z",
  "community_id": "1:abcdef",
  "zeek_uid": "C1",
  "flow_id": "f1",
  "payload": {
    "class_uid": 4001, "class_name": "Network Activity",
    "category_uid": 4, "category_name": "Network Activity",
    "type_uid": 400100, "activity_id": 0, "severity_id": 0,
    "time": 1798202096789,
    "metadata": {"version": "1.10.0", "product": {"name": "probe", "vendor_name": "probe"}, "profiles": []},
    "src_endpoint": {"ip": "10.0.0.1", "port": 51515},
    "dst_endpoint": {"ip": "10.0.0.2", "port": 443},
    "connection_info": {"protocol_num": 6},
    "traffic": {"bytes": 1234, "packets": 12},
    "start_time": 1798202096000, "end_time": 1798202096789
  },
  "raw": null
}
```

```json
{
  "probe_id": "probe-01", "source": "zeek", "event_type": "zeek.http",
  "event_version": "1.0.0", "event_id": "01J00000000000000000000001",
  "observed_at": "2026-12-25T12:34:56.789Z", "community_id": "1:abcdef",
  "zeek_uid": "C2", "flow_id": "f2",
  "payload": {
    "class_uid": 4002, "class_name": "HTTP Activity", "category_uid": 4,
    "category_name": "Network Activity", "type_uid": 400200,
    "activity_id": 0, "severity_id": 0, "time": 1798202096789,
    "metadata": {"version": "1.10.0", "product": {"name": "probe", "vendor_name": "probe"}, "profiles": []},
    "src_endpoint": {"ip": "10.0.0.1"}, "dst_endpoint": {"ip": "10.0.0.2"},
    "http_request": {"http_method": "POST", "url": {"url_string": "http://example.test/a", "hostname": "example.test"}, "user_agent": "curl/8"},
    "http_response": {"code": 200, "length": 42},
    "probe": {"http": {"request_body": "a=1"}}
  },
  "raw": null
}
```

```json
{
  "probe_id": "probe-01", "source": "zeek", "event_type": "zeek.dns",
  "event_version": "1.0.0", "event_id": "01J00000000000000000000002",
  "observed_at": "2026-12-25T12:34:56.789Z", "community_id": null,
  "zeek_uid": "C3", "flow_id": null,
  "payload": {
    "class_uid": 4003, "class_name": "DNS Activity", "category_uid": 4,
    "category_name": "Network Activity", "type_uid": 400300,
    "activity_id": 0, "severity_id": 0, "time": 1798202096789,
    "metadata": {"version": "1.10.0", "product": {"name": "probe", "vendor_name": "probe"}, "profiles": []},
    "src_endpoint": {"ip": "10.0.0.1"}, "dst_endpoint": {"ip": "10.0.0.53"},
    "query": {"hostname": "example.test", "type": "A"},
    "rcode": "NOERROR",
    "answers": [{"rdata": "93.184.216.34", "ttl": 300}]
  },
  "raw": null
}
```

```json
{
  "probe_id": "probe-01", "source": "zeek", "event_type": "zeek.ssl",
  "event_version": "1.0.0", "event_id": "01J00000000000000000000003",
  "observed_at": "2026-12-25T12:34:56.789Z", "community_id": "1:abcdef",
  "zeek_uid": "C4", "flow_id": "f4",
  "payload": {
    "class_uid": 4001, "class_name": "Network Activity", "category_uid": 4,
    "category_name": "Network Activity", "type_uid": 400100,
    "activity_id": 0, "severity_id": 0, "time": 1798202096789,
    "metadata": {"version": "1.10.0", "product": {"name": "probe", "vendor_name": "probe"}, "profiles": []},
    "src_endpoint": {"ip": "10.0.0.1", "port": 51515}, "dst_endpoint": {"ip": "10.0.0.2", "port": 443},
    "connection_info": {"protocol_num": 6},
    "tls": {"sni": "example.test", "version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "certificate": {"subject": "CN=example.test", "issuer": "CN=Test CA"}},
    "probe": {"tls": {"validation_status": "ok"}}
  },
  "raw": null
}
```

```json
{
  "probe_id": "probe-01", "source": "zeek", "event_type": "zeek.files",
  "event_version": "1.0.0", "event_id": "01J00000000000000000000004",
  "observed_at": "2026-12-25T12:34:56.789Z", "community_id": "1:abcdef",
  "zeek_uid": "C5", "flow_id": "f5",
  "payload": {
    "class_uid": 4001, "class_name": "Network Activity", "category_uid": 4,
    "category_name": "Network Activity", "type_uid": 400100,
    "activity_id": 0, "severity_id": 0, "time": 1798202096789,
    "metadata": {"version": "1.10.0", "product": {"name": "probe", "vendor_name": "probe"}, "profiles": []},
    "src_endpoint": {"ip": "10.0.0.1"}, "dst_endpoint": {"ip": "10.0.0.2"},
    "initiator_id": 0,
    "probe": {"file": {"fuid": "F1", "name": "a.bin", "mime_type": "application/octet-stream", "size": 42, "hashes": {"sha256": "..."}, "tx_hosts": ["10.0.0.1", "10.0.0.3"], "rx_hosts": ["10.0.0.2"], "conn_uids": ["C5"]}}
  },
  "raw": null
}
```

```json
{
  "probe_id": "probe-01", "source": "suricata", "event_type": "suricata.alert",
  "event_version": "1.0.0", "event_id": "01J00000000000000000000005",
  "observed_at": "2026-12-25T12:34:56.789Z", "community_id": "1:abcdef",
  "zeek_uid": null, "flow_id": "12345",
  "payload": {
    "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2,
    "category_name": "Findings", "type_uid": 200400,
    "activity_id": 0, "severity_id": 3, "time": 1798202096789,
    "metadata": {"version": "1.10.0", "product": {"name": "probe", "vendor_name": "probe"}, "profiles": []},
    "finding_info": {"uid": "suricata:12345:1", "title": "ET TEST signature"},
    "src_endpoint": {"ip": "10.0.0.1", "port": 51515},
    "dst_endpoint": {"ip": "10.0.0.2", "port": 80},
    "probe": {"suricata": {"signature_id": 1, "rev": 1, "category": "Potentially Bad Traffic"}}
  },
  "raw": null
}
```

## 5. 未知字段与扩展

- 已知但 OCSF 无位置的字段：放入 `probe.<domain>.<field>` 扩展；映射失败或整条未映射时 `payload=null`，原始字段放 envelope `raw`；不得覆盖 OCSF 标准字段，不得静默丢弃。
- 未知来源：保留原始 payload + `raw` 标记；validator 不因未知字段失败，但必须可审计。
- 扩展字段命名：`probe.<domain>.<field>`；版本化；禁止平台专用字段硬编码进核心。
- PII：明文保留不等于无保护落盘；**v1 必须给出 Kafka TLS/SASL、topic ACL、缓存权限/加密、保留/删除方案**。缓存 at-rest 加密/权限/密钥轮换按 SPK-04 #77 §4 的 v1 方案执行（AES-256-GCM、每段 DEK + KEK、目录 0700/文件 0600、禁止明文降级）；仅部署方式/KMS/retention 具体值待定，不得读成“是否加密待定”。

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

设计项（本草案已定，合并前由 QA 复核）：

- [x] OCSF pin 1.10.0；class/profile 按 §2.1 写死；不使用 optional profile。
- [x] envelope 与 `metadata` 关系按 §3 冻结：envelope 包 event，probe 字段不重复进 `metadata`。
- [x] `source`/`raw` 与 topic→source/event_type 映射按 §3 写死；新增 stream 必须先登记。
- [x] 核心 class 的字段映射与示例齐全（§4）；`ssl` 用标准 `tls`，`files` 用 Network Activity + `probe.file.*`（§4.1）。
- [x] topic/key/分区规则可执行；空键作为最后 fallback 已说明（§3）。
- [x] 缓存权限/加密/Kafka TLS/SASL/ACL/保留删除是 v1 必选项（§5）；加密/权限/轮换按 #77 §4 的 v1 方案，仅部署/KMS/retention 参数待定。
- [x] 未知字段/扩展/PII 策略明确（§5）。

实现项（FEAT-05 完成，不以本文代替）：

- [ ] JSON Schema/validator 按 §2.1/§3.1 拒绝缺失必填与错误 `type_uid`。
- [ ] 六个示例进 fixture，mock consumer 可重复消费。
- [ ] CI contract tests 可重复；不声称平台端到端交付。

## 9. 实现前待定参数

本文语义按本轮 probe-owned provisional 决策固定（整体仍是 WP0 草案，待平台确认）；以下仅是实现参数，不改变事件形状，由 FEAT-05/SPK-04 在编码前定值并写入 fixture：

1. `event_id` 生成算法与唯一性边界（ULID/UUIDv7；单 probe 内唯一 vs 全局唯一）。
2. `raw` 原始字段大小上限/截断策略，避免 Kafka 消息过大；截断必须可审计。
3. 缓存密钥部署方式（KMS/本地密钥文件）与 retention 的具体天数；加密算法/权限/轮换已按 #77 §4 定为 v1 要求，不是“是否加密”的开关。
