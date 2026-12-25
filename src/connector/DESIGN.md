# probe-connector（FEAT-04 WP5）

独立进程 `probe-connector`：把 Zeek writer（SPK-01 自定义 UDS 帧）与 Suricata EVE
（SPK-02 `unix_stream` NDJSON，仅 alert）归一化为 SPK-03 envelope，投递到 Kafka
producer 抽象。v1 只验收 **mock Kafka**（issue #70），真实 Kafka 连接器在后续里程碑接入。

## 1. 范围与边界

- connector 是 **server**：监听数据 UDS，writer/Suricata 作为 client 连接。
- topic 固定，不可配置：`probe.zeek.v1`、`probe.suricata.alert.v1`。
- connector 只负责 SPK-03 稳定核心：topic、envelope 必填键、`event_id`（ULID）、
  `observed_at`、`community_id`/`zeek_uid`/`flow_id`、分区键。OCSF payload 映射
  由 FEAT-05 提供 `IEventMapper` 注入；在映射器就绪前使用 `payload=null` +
  `raw=<原始记录>` 的合法形状（SPK-03 §3.1），不静默丢弃。
- **producer 负责 raw 截断**（FEAT-05 CONTRACT §6.2）：connector 对超过 64 KiB 的
  `raw` 截断并打 `_probe_truncated` 标记；FEAT-05 mapper 不截断。未知/非法来源
  字段由 mapper 落到 `payload.unmapped`，只有整条记录映射失败才使用 raw fallback。
  v1 尚未链接契约库，`IEventMapper` 注入点是后续阶段接 FEAT-05 的边界。
- connector **不写缓存**。writer 侧缓存（B）由 SPK-01/`src/egress/cache` 负责。
- 不做 inline 阻断、不做 Suricata 原始日志转发（仅 `event_type=alert`）。

## 2. 进程与线程

| 线程 | 职责 |
| --- | --- |
| main | `sigwait` 消费 SIGINT/SIGTERM，驱动优雅停机 |
| 状态机 | Kafka 探活、A/C 切换、状态文件 + 控制 UDS 心跳发布 |
| Zeek accept + 每连接 reader | 帧解码、seq 校验、ACK 策略、错误帧回执 |
| Suricata accept + 每连接 reader | NDJSON 行切分、仅 alert 入队 |
| publisher（单消费者） | 有界队列取记录、重试/退避、投递 mock Kafka |
| health（cpp-httplib） | 回环健康端点 |

所有 UDS 监听 socket 权限 `0660`，父目录 0755；进程不需要 root。

## 3. 数据面协议

### 3.1 Zeek（SPK-01）

- 请求：`len u32 | ver u8=1 | type u8=0x01 | seq u64 | stream_len u16 | stream |
  plen u32 | payload`，大端；payload 必须是单个 JSON object；上限 1 MiB。
- 响应：`len u32 | ver u8=1 | type u8(0x02 ACK / 0x03 ERROR) | seq u64 | epoch u64 |
  code u16 | mlen u16 | message`，上限 8 KiB；`message` 统一脱敏限长。
- `seq` 单连接严格递增；重连重置。ACK 每 N 帧（默认 64）或每 M ms（默认 1000）
  回一次 `0 OK`（可配置为 0 关闭对应触发）；丢弃的未登记 stream 也会 ACK。
  唯一的例外：收到 `BACKPRESSURE` 后 writer 可原 seq 重发该帧，connector 重新解码；
  其它重复/回退 seq 一律按协议错误关闭连接。
- 错误码：`0 OK`、`1 KAFKA_UNAVAILABLE`、`2 BACKPRESSURE`、`3 INTERNAL`、
  `4 PROTOCOL`、`5 CONNECTOR_STOPPING`。
- 协议错误（版本/类型/长度/JSON/seq 回退）回 ERROR 后关闭连接并审计。

### 3.2 Suricata（SPK-02）

- `unix_stream` NDJSON，一行一条 EVE 记录；超过 `max_line_bytes` 关闭连接并审计。
- 仅 `event_type=="alert"` 入队；其它类型计数 `eve_non_alert` 后跳过。
- EVE 没有响应通道：C/背压时只能丢弃并按 reason 限频审计。

## 4. Envelope、event_id 与分区键

```json
{
  "probe_id": "probe-01",
  "source": "zeek|suricata",
  "event_type": "zeek.conn|...|suricata.alert",
  "event_version": "1.0.0",
  "event_id": "<ULID, 26 chars>",
  "observed_at": "2026-12-25T12:34:56.789Z",
  "community_id": "1:abc" ,
  "zeek_uid": "C1",
  "flow_id": "12345",
  "payload": null,
  "raw": { "原始记录": "..." }
}
```

- 登记 stream：`conn`、`http`、`dns`、`ssl`、`files` → `probe.zeek.v1`；
  `notice` 明确排除，未登记 stream 丢弃并审计，不动态拼 event_type。
- `event_id`：48 位毫秒 + 80 位随机（同毫秒内单调 +1），Crockford Base32。
- 分区键优先级：`community_id` → `probe_id:event_id` → 空键（轮询）。
- 时间：`observed_at` 只来自来源记录。Zeek `ts`（epoch 秒，浮点/字符串）与 EVE
  `timestamp`（RFC3339，支持小数/时区偏移）；缺失或无法解析时**不生成事件**：
  返回 `kInvalidTimestamp`，ingest 计数 `*_invalid_timestamp`、按 reason 审计并丢弃
  （FEAT-05 CONTRACT §5.4 / MAPPING：不得伪造时间，禁止用接收时刻回退）。
  ACK 策略不变：Zeek 丢弃帧仍按 ACK 规则应答（writer 才能前移 seq），EVE 无响应通道。
- FEAT-05 注入点：实现 `IEventMapper::map_zeek/map_suricata_alert` 并放入
  `EnvelopeContext::mapper`；返回 true 时 `payload=<映射结果>`、`raw=null`。
- raw 上限（FEAT-05 CONTRACT §6.2）：`raw` 序列化后不超过 64 KiB（65536 B），
  **截断责任在 producer（connector），mapper 不截断**。超限时丢弃放不下的顶层
  字段（保留前缀字段），并保证三个审计键：
  `_probe_truncated=true`、`_probe_raw_bytes=<原始序列化字节数>`、
  `_probe_truncated_reason="raw exceeds 64KiB contract limit"`。validator 对
  `_probe_truncated` 报 `raw.truncated` warning；未标记却超限才算 `raw.oversize`
  error。截断预算预留 512 B 头寸，覆盖 nlohmann 与 Python json 的序列化差异。
- 空记录（`{}`）直接判协议错误：契约要求 `payload=null` 时 `raw` 为非空 object
  （schema `minProperties=1`），raw fallback 不得产出非法形状。

## 5. A/C 状态与失败语义（SPK-04）

- 状态只有 A/C；B 只存在于 writer 视角，connector 不参与缓存。
- 启动先发布 `C / startup_probe_pending`，首次探活成功后直接进 A；若启动阶段已观察
  失败，则后续恢复必须满足「连续成功 N 次 + 稳定窗口」。
- A → C：连续失败达到阈值（默认 6）或失败窗口达到 5 分钟。顺序：
  1. 内存状态切 C，停止接受数据；
  2. 原子写状态文件（tmp + fsync + rename + dir fsync）；
  3. 控制 UDS 广播；
  4. 向所有 Zeek 连接发 unsolicited `KAFKA_UNAVAILABLE`（`seq=0`）；
  5. 后续帧逐帧回 `KAFKA_UNAVAILABLE`，连接保持打开，**不写缓存**。
- C → A：连续成功 N 次（默认 3）且稳定 30 秒；先发布 A，再恢复接受数据。数据面
  不发“恢复”帧，writer 依据控制面/重连恢复发送。
- 优雅停机：先冻结状态机；A 下发 `CONNECTOR_STOPPING`（writer 按 B 缓存），C 下发
  `KAFKA_UNAVAILABLE`（不得误判为 B）；随后停止输入、排空有界队列、关闭控制面。
- 状态文件 `/run/probe/egress/connector-state.json`（单行 JSON）：
  `state`、`epoch`、`pid`、`boot_id`、`updated_monotonic_ms`、`reason`。
  控制 UDS `/run/probe/egress/connector.ctl` 推送同样的单行 JSON 帧。
- 状态发布失败策略（明确、非致命）：状态文件是持久副本，控制 UDS 是实时通道；
  writer 的权威 A/C 信号来自数据面逐帧响应（错误帧优先于状态文件）。原子写失败时
  计数 `state_file_errors` 并记 error 日志，**仍广播**控制 UDS，不回滚内存状态
  （A/C 只由探活决定）；下一次心跳重试写盘，恢复后自动追平。health 的
  `control.state_file_errors` 暴露该故障。故障注入见 `state_test.cpp`
  `test_status_publish_broadcasts_when_state_file_fails`。
- 探活是唯一 A/C 依据：v1 mock 使用 `<kafka.mock.probe_file>`，内容
  `down|unavailable|fail|false|c` 表示不可达；文件缺失视为可用。该文件仅用于
  CI/演练，**不是真实 Kafka 探活**。

### 5.1 probe 侧消费边界（FEAT-06b）

- probe 只读 `/run/probe/egress/connector-state.json`（shared observer，见
  `src/framework/include/probe/connector_state.hpp`），不订阅控制 UDS、不读
  connector 内部计数、**不复制**连续失败次数/稳定窗口等阈值。
- A/C 判定完全归 connector：probe 只在文件 fresh 且 `state_file` 的 `boot_id`
  与 `updated_monotonic_ms` 可信时行动；`unknown`/`unavailable`/stale 一律
  不动作（没有 connector 部署时不得误停业务）。
- `connector_state.control_business=false` 时 probe 只展示状态，不执行动作。
- fresh C → probe 停 capture/Zeek 送帧/pcap spool/Suricata feed；fresh A →
  自动恢复。probe **不 kill/重启 connector 或 Suricata 容器**，**不缓存**、
  **不回放**；connector 的 B 缓存语义不变。
- v1 的“Kafka 不可达”仍由 mock probe 文件模拟；真实 metadata/admin 探活和真实
  producer 不在 v1，probe 也不得声称做了真实 broker 探活。

## 6. 有界输入与投递

- 输入队列为有界 count 队列（默认 8192）。满时：Zeek 回 `BACKPRESSURE`（writer
  保留重试）；EVE 丢弃并审计。绝不阻塞 capture/反压 writer 之外的组件。
- publisher 单消费者；投递失败按 `retry.max_attempts` 重试并指数退避
  （`initial_backoff_ms` → `max_backoff_ms`）。重试耗尽丢弃并计数
  `dropped_retry_exhausted`；C 期间丢弃计 `dropped_c_state`；停机排空超时计
  `dropped_shutdown`。所有丢弃/重试/状态变化都有按 reason 限频的审计日志。
- v1 mock Kafka sink：`<kafka.mock.dir>/<topic>.ndjson`，每行

  ```json
  {"topic":"probe.zeek.v1","partition":0,"offset":12,"key":"1:abc",
   "timestamp_ms":1798202096789,"value":{<envelope>}}
  ```

  partition 由 key 的 FNV-1a 决定（空键轮询），offset 按 topic+partition 递增。
  真实 Kafka（SASL_SSL/TLS）后续里程碑只新增 `IKafkaProducer` 实现，失败语义不变。

## 7. 健康端点（BFF 契约 v1）

- 只监听回环：`GET http://127.0.0.1:8788/api/v1/health`；`GET /healthz` 为
  liveness（`200 ok`）。`health.port=0` 关闭。
- 返回字段（单对象 JSON）：顶层 `state`/`epoch`/`pid`/`uptime_ms`；`status`
  （含 reason/starting/stopping/失败与成功计数/失败阈值/最近探活时刻）；`kafka`
  （mode/producer/topics/bootstrap）；`inputs.zeek`/`inputs.suricata` 计数；
  `queue` backlog（depth/high_water/capacity）；`output` 投递计数；`drops`
  分类；`control` 计数；`last_error`（脱敏限长，null 表示无错误）。
- 不返回任何 payload、告警字段或密钥；`last_error` 只来自错误/审计文本。

## 8. 配置与秘密

- 来源：内置默认值 → `--config` JSON（默认 `/xbits/etc/connector.json`，缺失时生成
  默认文件）→ CLI（`--log-level`）→ 环境变量。
- `PROBE_KAFKA_SASL_USERNAME` / `PROBE_KAFKA_SASL_PASSWORD` 是唯一允许注入凭据的
  通道；配置文件出现非空 `sasl_password` 会被拒绝；`--print-config` 始终脱敏。
- `--check-config <path>` 只读校验（含环境变量覆盖），不创建目录/文件，退出码
  0/2。`--version`/`--help` 无需配置文件。
- 关键配置：`inputs.zeek.socket`、`inputs.suricata.socket`、`queue.capacity`、
  `kafka.mode=mock`、`kafka.mock.{dir,partitions,probe_file}`、`retry.*`、
  `control.{state_file,socket,heartbeat_ms}`、`probe.*`、`health.{host,port}`、
  `shutdown.drain_timeout_ms`、`log.level`。

## 9. 运行与运维

- 退出码：0 正常停机；2 配置/命令行错误或初始化失败。
- 停止：SIGTERM/SIGINT → 优雅停机（默认最多 5 秒排空）。SIGKILL 视同 connector
  崩溃：writer 按 B 缓存（本进程不参与）。
- 一个 socket 目录只跑一个 connector 实例；启动时只替换确认为 socket 的旧路径，
  不覆盖普通文件。
- 容器镜像见 `docker/connector/Dockerfile`：多阶段构建、非 root `ops` 用户、
  自带 `/xbits/etc`、`/xbits/data/mock-kafka`、`/run/probe/egress`；
  healthcheck 使用 bash `/dev/tcp` 访问 `/healthz`。

## 10. 测试与 CI

- 单元/组件测试（`src/connector/tests/*_test.cpp`，ctest 名称
  `connector_<name>_test`）：帧编解码/边界、ULID/时间/脱敏、envelope/分区键、
  缺/非法时间丢弃（`kInvalidTimestamp`）、配置校验与脱敏、A/C 状态机顺序、
  状态文件写失败仍广播的故障注入、队列/背压/ingest、publisher 重试与丢弃、
  健康 JSON、以及 mock writer+EVE → connector → NDJSON sink 的完整管线
  （含“缺 ts/timestamp 不进入 sink”的断言）。
- `connector-e2e` job：构建真实 `probe-connector` 可执行文件，用 Python fixture
  走 UDS 帧/EVE/健康端点/mock 探活文件，验证 A→C→A、缺时间丢弃计数与停机信号。
- `connector-image` job：`docker build` + 非 root 启动 + Docker healthcheck。
- build-test（cppcheck、ctest、`PROBE_WERROR=ON`）、clang-tidy（`clang-analyzer-*`、
  `bugprone-*` 作为 error）与 ASan+UBSan job 都覆盖 connector 源码。

## 11. 已知限制 / 未验证

- 真实 Kafka producer（SASL_SSL/TLS、admin/metadata 探活、broker ack 语义）未实现；
  mock probe file 不是 broker 探活。真实 Kafka/SASL_SSL/TLS 与真实 SIGKILL 联调
  按 issue #70 的 mock 范围不在本 PR 验证。
- **真实 UDS 慢读者/队列满端到端压测未做**：BACKPRESSURE 语义只由单元/组件测试
  （有界队列 + mock writer 重发）覆盖，未在真实 writer/capture 压力下验证。
- NDJSON mock sink 无轮转/容量上限（仅测试/演练用途）；真实 Kafka 路径必须依赖
  broker 的重试与保留策略。
- OCSF 映射库、schema/mapping/validator 属于 FEAT-05（契约见
  `src/contracts/ocsf-v1`）；connector v1 未链接契约库，`payload=null` 的 raw
  fallback 是契约允许的临时形状，不应被下游当作最终 schema。§4 的 64 KiB raw
  截断与审计键按 FEAT-05 CONTRACT §6.2 先行实现，接入 mapper 后行为不变。
- `payload.unmapped` 由 FEAT-05 mapper 产生；connector 自身不做字段级映射，
  因此 v1 不产生该容器。
- 未实现 SIGHUP 热加载、优雅停机期间新连接拒绝（停机窗口极短）、以及 syslog/
  journald 之外的日志落盘；日志输出到 stderr，由容器运行时收集。
- 未在真实 writer/Suricata 容器联调；协议一致性由 DESIGN 文档、帧测试与 mock
  fixture 覆盖，端到端联调仍待 QA链 在集成环境验证。
