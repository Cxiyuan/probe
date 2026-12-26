# SPK-01：自定义 Zeek log writer（WP0 草案）

> 状态：WP0 设计原文 + SPK-01 实现记录。§1–§10 保留 WP0 评审时的草案文本（含
> “B 缓存”等尚未实现的 SPK-04 目标）；**实际落地行为以 §11 为准**。实现分支
> `feat/zeek-log-writer`，PR 见 §11.6；构建/测试全部在 GitHub Actions 完成。
> 关联：issue #62 / ADR-0001 第 4.8、4.10.1 节。
> 约束：所有构建/测试走 GitHub Actions，本地不编译。

## 1. 背景与目标

Zeek 现有 stdout/tmpfs 传输路径均被撤回：

- stdout：`LogAscii::output_to_stdout=T` 会把所有 stream 路径重定向到 `/dev/stdout`，JSON 模式没有 `_path`，多个 writer 线程会交错；仅允许单 stream 调试。
- tmpfs：不再作为选定方案，不得按 tmpfs 写验收或人日。
- 外部 tail 文件：正常路径不落盘，且无法解决背压/重连语义。

目标：在 Zeek 进程内用 C++ 自定义 writer，把每个日志记录带 stream name 送到 connector；明确 framing、背压、重连、写失败和“connector 崩溃才允许缓存”的接口。

## 2. 非目标

- 不实现 Kafka producer/consumer；由 WP5 connector 负责。
- 不做完整 OCSF 映射；由 SPK-03/FEAT-05 负责。
- 不把 Kafka 不可达当成本 writer 的缓存触发条件。
- 不承诺 HTTPS 解密、inline 阻断或平台联调。

## 3. 候选传输与结论

| 方案 | 结论 | 理由 |
| --- | --- | --- |
| stdout | 否 | 多 stream 交错、JSON 无 `_path`、无法可靠分帧；只可单 stream 调试 |
| tmpfs 文件 | 否（已撤回） | 内存/容量不可控，崩溃丢数据；用户已改为自定义 writer |
| 常规 log 文件 + tail | 否 | 正常路径落盘，和“不落盘”边界冲突；故障语义仍要另做 |
| Unix domain socket（SOCK_STREAM） | **WP0 推荐** | 本机、权限可控、支持 framing；connector 可独立进程/容器（共享 socket 卷） |
| Broker publisher | 备选 | Zeek 原生生态，但引入 Broker 依赖/运维面；需证明故障与背压语义 |
| 第三方 Kafka writer 插件 | 最后回退 | 不是 Zeek 9.0.2 原生能力；维护/许可/故障语义不可控 |

WP0 默认按 UDS 设计；Broker 仅在 UDS 无法满足（如跨主机）时重新评估。不得把“推荐”写成“已冻结”。

## 4. 建议的线协议（草案）

- 路径：`/run/probe/zeek-log.sock`（可配置；最终路径由部署/WP7 定）。
- 类型：`SOCK_STREAM`，writer 为 client，connector 为 server。
- 双向帧；所有整数大端：

```text
请求（writer → connector）:
+--------+--------+--------+--------+-----------+----------+--------+-------------+
| len u32| ver u8 | type u8| seq u64| stream_len| stream   | plen   | payload     |
|        |        | 0x01   |        | u16       | (UTF-8)  | u32    | (JSON)      |
+--------+--------+--------+--------+-----------+----------+--------+-------------+

响应（connector → writer）:
+--------+--------+--------+--------+--------+--------+--------+---------+
| len u32| ver u8 | type u8| seq u64| epoch  | code   | mlen   | message |
|        |        |0x02/03 |        | u64    | u16    | u16    | (UTF-8) |
+--------+--------+--------+--------+--------+--------+--------+---------+
```

- `len` = 后续字节数（请求：ver+type+seq+stream_len+stream+plen+payload；响应：ver+type+seq+epoch+code+mlen+message）；请求上限 1 MiB，响应上限 8 KiB；超限/非法长度关闭连接并审计。
- `type`：`0x01` DATA、`0x02` ACK、`0x03` ERROR。`seq` 单连接单调递增，响应回显请求 `seq`；连接级 unsolicited ERROR 用 `seq=0`。重连后 `seq` 重置；协议帧没有 writer 侧稳定记录 ID，`event_id` 由 connector 对每帧生成，因此跨连接重发是 **at-least-once**：同一 payload 可能产生多条 `event_id` 不同的 envelope，`probe_id:event_id` 只能去掉同一 envelope 的重复投递，不能去跨连接重复（详见 §11.3）。
- `epoch` 是 connector 启动代次；writer 在重连后校验 epoch，拒绝旧连接残留响应。
- `code`：`0 OK`、`1 KAFKA_UNAVAILABLE`、`2 BACKPRESSURE`、`3 INTERNAL`、`4 PROTOCOL`、`5 CONNECTOR_STOPPING`。`message` 是脱敏、限长 UTF-8 文本，不放大 payload。
- `payload` = 单条 Zeek JSON 记录，不含换行；writer 不拆 JSON，不改变字段。
- 一帧一条记录；同一 stream 内保持 Zeek 写出顺序；跨 stream 不承诺全局顺序。
- 连接建立后不做握手/认证协商；connector 通过读取帧识别版本。版本不匹配时关闭连接并记录原因。
- 不在协议里放 Kafka topic/partition；由 connector 根据 stream/event 映射。

### 4.1 响应读循环与错误语义（冻结）

- 每个连接一个独立 reader 线程；writer 发送线程不得阻塞等 ACK。reader 负责解码响应、校验 `len/ver/type/seq/epoch`、更新错误状态；非法/超长/截断响应 → 关闭连接、审计、按 connector 不可用处理。
- ACK 可选：connector 每 64 帧或每 1 秒回一次 `0 OK`；ACK 只用于流控/诊断，不作为投递语义（broker ack 也不等于平台消费）。
- `KAFKA_UNAVAILABLE` 必须由 connector 在拒绝数据写入**之前**发送；SPK-04 要求 C 期间保持数据 UDS 打开并逐帧返回该错误。writer 收到后立即走 SPK-04 的 C 状态：**不写缓存、停业务**。该错误帧是 C 的权威信号，即使控制面状态文件缺失/过期也按 C 处理。
- `CONNECTOR_STOPPING`：connector 优雅停机/排空，writer 按 connector 不可用处理（B：有界缓存），不得误判为 C。
- `BACKPRESSURE`：保留未发送帧、退避重试；不因单次背压写缓存；持续背压按 connector 不可用策略处理并审计。
- `INTERNAL`/`PROTOCOL`：关闭连接并审计；控制面新鲜 C 时按 C，否则按 B。
- 数据连接断开且没有任何 `KAFKA_UNAVAILABLE`：读 SPK-04 控制状态；新鲜 C → C，否则 B 缓存并审计 `STATE_UNKNOWN`。禁止在收到 `KAFKA_UNAVAILABLE` 后写缓存。

## 5. 写路径与线程模型

- 以 Zeek C++ 插件实现 `logging::WriterBackend`（需在 Zeek 构建侧编译；具体打包在 WP0 验证）。
- `Write()` 在 Zeek logging 线程调用；不得执行阻塞 connect/磁盘 IO。
- 每 stream 一个有界队列 + 独立发送线程；队列上限按条数/字节双限，配置项在 WP0 定。
- 每连接一个独立 reader 线程（§4.1）；发送线程与 reader 通过原子错误状态/有界事件通信，不共享可变缓冲。
- 发送线程非阻塞写；`EAGAIN` 时保留未写完的帧，等待可写；不得无限增长。
- 队列满时默认**丢新记录并审计**（丢最旧会破坏流内顺序；最终由 WP0 决策）。
- 任何路径都不得反压 capture；Zeek 侧可以丢日志，但不能阻塞 probe 收包线程。

## 6. 失败语义

| 场景 | writer 行为 | 是否写缓存 | 审计/告警 |
| --- | --- | --- | --- |
| connector 正常、Kafka 正常 | 直写 UDS | 否 | 无 |
| connector 进程不存在/连接拒绝 | 尝试重连；进入 connector 不可用状态 | **是**（有界缓存） | 记录原因、缓存字节/丢弃 |
| connector 进程崩溃后重启 | 重连；直写新数据，按序排空缓存 | 恢复期间是 | 记录恢复/排空/重复 |
| UDS 慢读者/队列满 | 有界队列；满则丢新并审计 | 不因慢读单独写缓存；持续超时按 connector 不可用处理 | 记录队列深度/丢弃 |
| UDS 写部分成功/断连，无 `KAFKA_UNAVAILABLE` | 保留未完成帧，重连后重发或丢弃（按 WP0 决策）；读控制状态 | 新鲜 C 则否；否则 connector 不可用则缓存 | 记录半帧/重连/`STATE_UNKNOWN` |
| **Kafka 不可达（connector 仍活着）** | connector 先发 `KAFKA_UNAVAILABLE` 错误帧，再拒绝数据写入；C 期间保持数据 UDS 打开；writer 停业务 | **否** | 由 connector/BFF 上报 |
| `CONNECTOR_STOPPING` | 优雅停机/排空；writer 停止新写入 | **是**（按 B 有界缓存） | 记录停机/排空 |
| `BACKPRESSURE` | 保留未发送帧、退避重试 | 单次背压否；持续不可用按 B | 记录背压时长/深度 |
| 缓存盘满 | 按 SPK-04 的淘汰/丢弃顺序并审计 | 是 | 必须审计 |
| 磁盘 IO 错误/权限错误 | 停止缓存写入，保留直写尝试；上报 | 否（无法写） | 错误日志/健康状态 |

关键边界：writer 只能根据“connector 是否可用”决定是否缓存；**不能把 Kafka 不可达误判为 connector 崩溃**。connector 必须在 Kafka 不可达时先发 `KAFKA_UNAVAILABLE` 错误帧（并更新 SPK-04 控制状态），writer 收到即停业务、**不写缓存**；没有该帧的断连才按 connector 不可用处理。

## 7. 与缓存目录的接口

- 缓存由 writer 通过共享 egress cache writer 库直接写 `/xbits/data/cache/kafka-logs-push/zeek/<stream>/`；v1 不引入独立 relay 进程（与 SPK-04 §10.3 一致）。
- 缓存格式需与 UDS 帧一致或可转换；必须有 writer 侧稳定记录 ID/sequence 才能
  支持恢复去重。当前 v1 帧没有该 ID（§11.3 已改为 at-least-once），SPK-04 需
  补齐后才能承诺缓存恢复去重。
- 缓存只保留待投递事件，不是查询库；投递后删除。
- 原子写/manifest/fsync/权限/加密/清理在 SPK-04 细化，本 issue 只定接口。

## 8. 测试计划

### 单元/组件

- 帧编码/解码：长度、版本、stream、1 MiB 上限、截断帧、非法长度。
- 响应帧：`seq` 回显、`epoch` 校验、ACK/ERROR 解码、8 KiB 上限、非法/截断响应关闭连接。
- 错误语义：`KAFKA_UNAVAILABLE` → 不缓存；`CONNECTOR_STOPPING` → B 缓存；`BACKPRESSURE` → 重试不缓存；`INTERNAL`/`PROTOCOL` → 关闭 + 按控制状态分类。
- 有界队列：满、慢读、丢弃、审计计数。
- 重连：连接拒绝、断连、半帧、重连后顺序；控制面缺失 + 无错误帧 → `STATE_UNKNOWN`/B。
- 缓存切换：connector 不存在 → 缓存；恢复 → 直写 + 排空；Kafka 不可达替身 → 先发 `KAFKA_UNAVAILABLE`，writer 不缓存。

### Zeek 9.0.2 集成

- 最小 Zeek 配置加载 writer 插件，产生 conn/http/dns 日志。
- 确认 JSON 无 header meta、无 `_path` 时 stream name 仍由 writer 提供。
- 多 stream 并发不交错；单帧完整。
- 杀死 connector / 慢读 / 磁盘满（tmp 目录替身）行为符合上表。

### CI

- 单元测试用替身 UDS server，不依赖真实 Zeek。
- Zeek 集成测试可标记为非阻塞/单独 job；未跑过的能力不得写“已验证”。

## 9. WP0 退出标准

- [ ] UDS vs Broker 结论有证据，不模糊。
- [ ] 帧格式/上限/版本/stream 语义冻结到可实现。
- [ ] 双向请求/响应帧、错误码、reader 循环冻结；`KAFKA_UNAVAILABLE` 与 `CONNECTOR_STOPPING` 可测试。
- [ ] 队列/背压/丢弃策略明确，capture 不被反压。
- [ ] connector 崩溃 vs Kafka 不可达的判定接口明确。
- [ ] 缓存写入者已选：共享 egress cache writer 库（§7），无独立 relay。
- [ ] Zeek 9.0.2 最小集成跑通，或明确未跑通及原因。
- [ ] 形成 FEAT-04 可执行的接口清单。

## 10. 未决问题

1. Zeek 9.0.2 的 WriterBackend 插件 API/构建方式与容器镜像如何集成？
2. UDS 放在宿主/容器共享卷还是 abstract namespace？权限/ SELinux 如何？
3. 半帧重发是否会造成重复？`event_id` 由谁生成（见 OCSF §9）？
   已由 §11.3 回答：会重复，投递语义为 at-least-once；`event_id` 由 connector
   对每帧生成，writer 无稳定 record_id。
4. 队列满丢新 vs 丢旧？是否需要按 stream 优先级？
5. 多 connector 实例/多 probe 时 UDS 路径如何隔离？

## 11. SPK-01 实现状态（`feat/zeek-log-writer`）

本节记录实际落地内容；与 §1–§10 草案不一致处，以本节为准。

### 11.1 插件、镜像与加载方式

- Zeek 9.0.2 `logging::WriterBackend` C++ 插件，插件名 `PROBE::UDSWriter`，
  注册名为 `PROBE_UDS`，脚本侧写作 `Log::WRITER_PROBE_UDS`。
  Zeek 9.0.2 的 `WriterBackend` API 满足需求，无需降级方案：`DoWrite()` 在
  Zeek logging 线程被调用，后台 sender/reader 线程负责 UDS 与响应处理。
- 源码：`docker/zeek-ndpi/writer-plugin/`（独立 Zeek 插件目录，与 nDPI 插件
  `docker/zeek-ndpi/plugin/` 分离，互不影响构建、激活与 M1 回归）。
- 镜像：`docker/zeek-ndpi/Dockerfile` 新增 `writer-build` stage（复用
  `plugin-build` 工具链），产物 `lib/PROBE-UDSWriter.<arch>.so` +
  `__zeek_plugin__` 安装到 `/opt/zeek-probe-writer/plugin`。运行时
  `ZEEK_PLUGIN_PATH=/opt/zeek-ndpi/plugin:/opt/zeek-probe-writer/plugin`，
  `ZEEK_PLUGIN_ACTIVATE=NDPI::Zeek,PROBE::UDSWriter`；`zeek -N` 同时列出两个
  插件。镜像仍为 `linux/amd64`，基础镜像与 nDPI pin 未变；运行时沿用基础镜像
  的默认用户（root，Dockerfile 未设 `USER`）。e2e 以非 root 用户跑 pcap 与
  `zeek -N`，证明插件本身不要求 root；生产 sidecar 的 user/caps 由部署
  （WP7）决定，live capture 至少需要 `CAP_NET_RAW`，非 root 还需可写的日志
  目录与 `/run/probe`。
- 脚本：`docker/zeek-ndpi/scripts/probe-writer.zeek`，由 `entrypoint.sh`
  默认追加（`ZEEK_PROBE_WRITER_SCRIPT` 可覆盖；置空恢复旧行为）。默认把
  `Conn/HTTP/DNS/SSL/Files` 五个 stream 的 `default` ASCII filter 移除，改为
  `ProbeWriter::filter_name`（`probe-uds`）+ `Log::WRITER_PROBE_UDS`，`path`
  即 stream 名。`notice` 不在 routes 中，仍写默认 ASCII `notice.log`，**不会**
  进入 writer/connector/Kafka。
- 记录序列化使用 Zeek 自带 JSON formatter（`TS_EPOCH`，即 `ts` 仍为原始
  epoch 秒），字段名/值由 Zeek 决定，writer 不增删改字段；`event_id` 由
  connector 生成（writer 不引入额外字段）。

### 11.2 配置项与默认值

脚本常量（均 `&redef`，经 `ProbeWriter::filter_config()` 传入 filter 的
`config` 表；C++ 侧 `parse_client_config()` 校验）：

| 选项 | 默认值 | 说明 |
| --- | --- | --- |
| `socket_path` | `/run/probe/zeek-log.sock` | connector 数据面 UDS（writer 为 client） |
| `state_file` | `/run/probe/egress/connector-state.json` | SPK-04 控制状态，仅用于离开 C |
| `queue_capacity` | 8192 | 每 stream 队列条数上限 |
| `queue_bytes` | 16777216 (16 MiB) | 每 stream 队列字节上限 |
| `max_inflight_frames` | 64 | 已发送未 ACK 帧数上限（慢 connector 时封顶内存） |
| `max_inflight_bytes` | 8388608 (8 MiB) | 已发送未 ACK 字节上限 |
| `reconnect_initial_ms` | 100 | 指数退避初值 |
| `reconnect_max_ms` | 5000 | 指数退避上限 |
| `connect_timeout_ms` | 1000 | 有界非阻塞 connect（sender 线程） |
| `write_stall_timeout_ms` | 5000 | 发送无进展超时 → 关闭 + 重连 |
| `state_poll_ms` | 500 | C 状态轮询状态文件间隔 |
| `flush_timeout_ms` | 2000 | `DoFinish()` 有界排空上限 |
| `audit_interval_ms` | 5000 | 周期审计行间隔；0 关闭周期行（final 行仍输出） |
| `enabled` | T | F 时保留默认 ASCII writer（e2e timer 脚本用） |
| `remove_default_filter` | T | 是否移除 routed stream 的 `default` filter |
| `filter_name` | `probe-uds` | filter 名 |
| `routes` | Conn/HTTP/DNS/SSL/Files | stream 表 |

`max_inflight_bytes` 接受范围是 `[1048576, 1073741824]`：下限即一条最大请求
body（1 MiB），低于它的值无法容纳任何满帧，配置解析直接失败。

注意：表里是**脚本常量名**（命令行用 `ProbeWriter::<name>=...` 覆盖）。
`filter_config()` 会把 `socket_path` 映射为 filter `config` 表的键 `socket`；
其余键名与常量名一致。`path` 字段即 connector 的 stream 名。

### 11.3 帧、线程、队列、丢弃、重连、半帧（实际行为）

- 线协议与 §4 一致；补充冻结语义：`len` 指**后续 body 字节数**，不含 4 字节
  `len` 前缀。请求上限 1 MiB、响应上限 8 KiB 均按 body 计（writer 与
  connector 一致）；恰好等于上限合法，超 1 字节即拒绝。
- 每 stream 一个 writer 实例：`Write()` 只做 JSON 序列化 + 有界入队，
  **不 connect、不写盘、不阻塞**；sender 线程负责连接、编码、非阻塞写、
  退避重连；每连接一个 reader 线程解码响应并校验
  `len/ver/type/seq/epoch`。任意队列/错误路径都不反压 Zeek capture。
- 队列：条数 + 字节双上限，满时**丢新记录**并累计审计（`queue_drop_new`），
  已有记录保持 stream 内 FIFO；`max_inflight_*` 为第二道内存上限。
  `max_inflight_bytes` 的配置下限是一条最大请求 body（1 MiB），低于它的配置
  直接拒绝；sender 另对单条大于 inflight 字节窗口的记录直接 drop 并审计
  `frame_too_large`（计入 `dropped_oversize`），绝不 requeue 死循环。
- **投递语义为 at-least-once**：断连、半帧重发、`CONNECTOR_STOPPING` 等情况下
  未 ACK 的 payload 会再次发送。若 connector 已发布但 ACK 丢失，Kafka 中会
  出现同一 payload 的多条 envelope，每条 `event_id` 不同（connector 每帧
  生成），writer 没有稳定 record_id；`probe_id:event_id` 只能去掉同一 envelope
  的重复投递，不能去跨连接重复。下游如需去重必须使用报文级键（如 5 元组 +
  时间戳 + signature）或接受重复；协议升级（稳定 record_id）列为未来工作。
- `seq` 每连接从 1 递增、严格单调；重连后重置。响应 `seq` 必须匹配当前
  inflight 最早帧，`epoch` 必须匹配连接建立后首个响应记录的 epoch，否则按
  协议错误关闭连接并重连（`epoch` 变更时 ACK/ERROR 均视为非法）。
- `ACK` 逐帧匹配并释放 inflight（connector 可合并 ACK：ACK 之前的所有 inflight
  均视为已确认）。
- `BACKPRESSURE`：保留该帧，退避后**同 seq** 重试；仅当该帧仍是最后已发送帧
  时安全；若其后已有新帧发送，则关闭连接、把未 ACK 帧按原顺序放回队首并以
  新 seq 重发（at-least-once，可能重复，见上）。审计
  `backpressure` / `backpressure_retry`。
- `INTERNAL`/`PROTOCOL`：关闭连接 + 审计，按重连退避恢复。
- `KAFKA_UNAVAILABLE`：进入 C。**清空队列/inflight/backpressure 重试缓冲，
  本进程内不再写任何记录（不缓存、会丢）**，审计 `kafka_unavailable`；C 期间
  新记录直接丢弃并累计 `c_state_drop_new`，不再尝试连接。仅当 SPK-04 状态
  文件变为 `"state":"A"` 且 mtime 晚于进入 C 的时刻（或进入 C 时文件不存在
  的最近 2 s 回退）时审计 `kafka_recovered` 并重连；状态文件缺失则保持 C 直到
  Zeek 重启。进入 C 时只记录"待取 mtime"，实际 `stat()` 由 sender 线程在
  `mu_` **之外**执行（挂死的文件系统不会阻塞 `enqueue()`）。
- `CONNECTOR_STOPPING`：按 connector 不可用（B）处理——关闭连接、未 ACK 帧
  放回队首、按退避重连；**不**进入 C，也**不**写任何磁盘缓存。审计
  `connector_stopping`。
- 半帧：请求方向若一帧只写出部分字节后连接断开，整条 payload 放回队首，重连
  后以新 seq 重发，并按帧计一次 `half_frames`、审计 `half_frame request
  bytes=<n>`；响应方向已读字节按 `len` 丢弃，连接关闭重连，审计
  `half_frame bytes=<n>`；两者都不计入 ACK。
- `DoFinish()`：停止接收新记录，在有界 `flush_timeout_ms` 内等待队列 + inflight
  排空；超时则丢弃剩余记录并计入 `dropped_finish`，随后 join 线程并输出
  `event=final` 审计行（含累计计数）。停机不无限阻塞 Zeek。
- 审计输出到 stderr 一行一条：`PROBE_UDS audit stream=<s> event=<e> ...`；
  审计先进入 256 行的有界 outbox（超限丢新，计入 `audit_dropped`），由
  `flush_audits()` 在**调用线程**（sender、finish 或 heartbeat）同步写入
  stderr。因此 **stderr 阻塞会阻塞正在 flush 的线程（sender 或 `DoFinish`）**；
  `enqueue()` 本身不写审计、不受影响。该限制与 §11.7 一致。

### 11.4 失败语义（与 §6 的差异）

**本轮不实现磁盘缓存（SPK-04 推迟）**。因此：

| 场景 | 实际行为 | 是否缓存 |
| --- | --- | --- |
| connector 不存在/拒绝/崩溃（B） | 有界内存队列 + 指数退避重连；队列满丢新并审计 | 否，**会丢** |
| connector 重启 | 重连；队首未 ACK 帧以新 seq 重发；seq 重置 | 否 |
| Kafka 不可达（connector 存活，C） | 收到 `KAFKA_UNAVAILABLE` 后清队停写，逐条丢新并审计；`state_file` 变 A 后恢复 | 否，**会丢** |
| `CONNECTOR_STOPPING` | 按 B 处理（队列 + 重连） | 否，**会丢** |
| 队列/inflight 满、慢读 | 丢新 + 审计；不反压 capture | 否，**会丢** |
| 单条记录大于 `max_inflight_bytes` | sender 直接 drop + `frame_too_large` 审计（`dropped_oversize`），不 requeue | 否，**会丢** |
| `INTERNAL`/`PROTOCOL`/半帧 | 关闭 + 重连；未 ACK 帧按序重发 | 否 |
| 磁盘满/IO 错误 | 不适用（writer 不写盘） | — |

- C 与 B 的判定**只**依赖数据面错误帧：`KAFKA_UNAVAILABLE` → C；
  `CONNECTOR_STOPPING`/普通断连 → B。不会把 C 当 B 缓存，也不会把 B 当 C
  永久停写。C 的恢复只能由 SPK-04 状态文件 `A` 触发（该文件由 connector 在
  广播 `KAFKA_UNAVAILABLE` **之前**写入，避免竞态）。
- 普通断连但状态文件显示新鲜 C 时：本轮与 §4.1 草案的差别是**不**据此直接进
  C（writer 只在收到数据面 `KAFKA_UNAVAILABLE` 时进 C），而是保持 B 重连；
  重连后 connector 会再次逐帧返回 `KAFKA_UNAVAILABLE`，随即进入 C。这样避免
  仅凭文件时间戳误判，同时不会把 C 当 B 长期缓存。

### 11.5 与 connector 的边界

- connector 数据面负责：读取帧、`stream` 路由（conn/http/dns/ssl/files →
  `probe.zeek.v1`）、生成 `event_id`、`observed_at`（Zeek `ts` → RFC3339 ms）、
  envelope 与 Kafka 投递；`notice` 不在路由表，writer 也不发送。
- `event_id` 由 connector **对每一帧**生成（当前实现为 ULID），重发帧会得到
  新的 `event_id`，且 writer 不携带稳定 record_id。因此 `probe_id:event_id`
  只能识别"同一 envelope 被重复投递"，不能识别跨连接的重发；跨连接重复见
  §11.3 与 §11.7。若某记录的 payload 中没有 `community_id`，connector 的
  Kafka partition key 回退可能使重发副本落到不同 partition。
- 当前 connector（main `56b0493`）OCSF mapper 尚未落地（FEAT-05），envelope 为
  `payload=null` + `raw=<Zeek JSON>` 回退；writer 侧不感知该差异。
- Kafka 不可达时 connector 先落 SPK-04 状态文件（`"state":"C"`）再广播
  `KAFKA_UNAVAILABLE`；writer 收到错误帧即 C。优雅停机在 A 下发送
  `CONNECTOR_STOPPING`。

### 11.6 测试与 CI 证据

工作流：`.github/workflows/zeek-writer.yml`（push 全部分支 + PR；paths：
`docker/zeek-ndpi/**`、工作流自身；两个阻塞 job，无 `continue-on-error`）。

1. `writer-core`：CMake 构建 writer 核心 + `ctest`，含 ASan/UBSan 构建。
   覆盖：帧编码/解码边界（1 MiB body、截断、非法长度/stream/版本）、响应
   解析（seq/epoch 校验、错误码、8 KiB body、半帧）、队列双上限与丢新审计、
   重连/退避、`CONNECTOR_STOPPING`、`KAFKA_UNAVAILABLE` 不缓存 + 状态文件
   恢复、`BACKPRESSURE` 同 seq 重试、`finish()` 有界排空；at-least-once 回归
   （ACK 丢失后重连重发同一 payload）、超限单帧 drop 不 requeue、请求方向部分
   写计入半帧、`stat()` 挂死时 `enqueue()` 不阻塞、`max_inflight_bytes` 下限。
2. `writer-e2e`：构建 `zeek-ndpi:ci` 镜像（记录耗时）→ 非 root `zeek -N`
   断言 `NDPI::Zeek` 与 `PROBE::UDSWriter` → 重跑 M1 pcap 回归（nDPI 插件
   不变）→ 构建真实 `probe-connector`（mock Kafka）→ 用 m1 pcap 跑真实
   Zeek 9.0.2 + `main.zeek` + `probe-writer.zeek`：
   - connector 收到 conn/http/dns（有 files/ssl 则一并校验）帧；两个 topic
     均有合法 envelope（非空 `event_id`、`observed_at` 对齐 Zeek `ts`、
     `community_id` 或回退 key），固定 pcap 的 envelope 数断言为 31；
   - 五个 nDPI 字段（`ndpi_master/ndpi_app/ndpi_category/ndpi_confidence/
     ndpi_guessed`）经 writer → connector → mock Kafka 后原样保留（当前
     envelope 在 `raw`，断言同时接受未来 `payload.unmapped`）；四路流逐字段
     严格相等（40001 TLS/Google/Web、40002 TLS/Cloudflare/Web、40003
     Unknown/HTTP/Web、40004 Unknown/DNS/Network，`ndpi_guessed=false`），
     不是"仅非空"；
   - routed stream 不再产生 ASCII 数据行；`notice` 不进入 connector/Kafka；
   - 无 reader / 慢 connector 不阻塞 Zeek；connector 重启后重连、seq 重置，
     重启后记录数至少恢复并继续增长（精确条数依赖时序）；
   - mock probe 文件切到不可用 → `KAFKA_UNAVAILABLE` → C：停写、逐条丢新
     审计、sink 不增长；切回可用 → 状态文件 A → 恢复（恢复窗口内的 gap 由
     设计丢弃，允许 seq 缺口）；
   - 非 root 跑 pcap 证明插件不要求 root（timer 流用 root + NET_RAW 仅为
     `-i lo` 抓包）；
   - 默认 entrypoint 冒烟：不带自定义 writer 脚本起容器，断言
     `ProbeWriter: dns -> PROBE_UDS /run/probe/zeek-log.sock` 且
     `/run/probe/egress` 已被创建（覆盖默认路径）；
   - 投递语义为 at-least-once：e2e 只断言投递、stream 内顺序与 payload 内容，
     **不**断言 `event_id` 唯一或去重（重复 envelope 属预期）。

   CI 运行记录（PR #114，代码 head `852b3db`，全部 GitHub Actions）：

   | 工作流 | 运行 | 触发 | job 结论 |
   | --- | --- | --- | --- |
   | `zeek-writer` | [51838789725](https://github.com/Cxiyuan/probe/actions/runs/51838789725) | push | `writer-core` / `writer-e2e` 均 success |
   | `zeek-writer` | [51838795701](https://github.com/Cxiyuan/probe/actions/runs/51838795701) | PR | `writer-core` / `writer-e2e` 均 success |
   | `zeek-ndpi`（回归） | [51838789707](https://github.com/Cxiyuan/probe/actions/runs/51838789707) | push | `image-smoke` / `plugin-clang-tidy` / `plugin-sanitizer` 均 success |
   | `zeek-ndpi`（回归） | [51838795717](https://github.com/Cxiyuan/probe/actions/runs/51838795717) | PR | 同上，均 success |
   | `ci.yml` | [51838789687](https://github.com/Cxiyuan/probe/actions/runs/51838789687) | push | 全部 job success，含 `directory-qa`（ruff/compileall）与 `contract-tests` |

   - 镜像 `zeek-ndpi:ci` 构建耗时：writer-e2e 日志
     `zeek image build duration: 58s`（runner 上 docker build，含 nDPI +
     writer 两个插件 stage；首次运行含基础层缓存缺失时曾达 ~69s）。
   - 关键日志行（writer-e2e，push run）：
     - `zeek -N` 同时列出 `NDPI::Zeek - nDPI per-connection classification
       (dynamic, version 0.2.0)` 与 `PROBE::UDSWriter - SPK-01 Zeek log
       writer over a Unix domain socket (dynamic, version 0.1.0)`；
     - `default entrypoint: writer attached on /run/probe paths,
       /run/probe/egress created`（默认路径冒烟）；
     - `PROBE_UDS writer attached: stream=conn|http|dns|ssl|files`（五路）；
     - `pcap envelopes validated: 31 records, event types ['zeek.conn',
       'zeek.dns', 'zeek.files', 'zeek.http', 'zeek.ssl']`（条数为断言）；
     - `nDPI preserved port=40001 view=raw master=TLS app=Google
       category=Web confidence=DPI guessed=False`（40001–40004 共四行，
       40002 Cloudflare / 40003 HTTP / 40004 DNS；四路字段均为严格断言）；
     - `connector restart recovered: 20 records, seq max=20, seq contiguous`；
     - `state C: writer dropped and audited new records, sink unchanged (20)`；
     - `state A recovered: 30 records, seq gap retained (no disk cache),
       seq max=50`；
     - `timer shutdown: final audit present, no notice in probe.zeek.v1`；
     - `writer e2e OK: real Zeek -> PROBE_UDS -> connector -> mock Kafka,
       nDPI preserved, reconnect recovered, C audited with no cache`。
   - 说明：表中的 push/PR 运行对应当前 `docker/zeek-ndpi/**` 代码 head
     `852b3db`。之后的提交只改文字（`.md`）：`push` 事件受 paths 过滤不会
     重跑；`pull_request` 事件按 PR 整体 diff 判定，仍会重跑同一套用例，所
     覆盖的 `docker/zeek-ndpi/**` 内容与 `852b3db` 完全一致。

### 11.7 剩余风险与未验证项

- 真实 Kafka/SASL/TLS 未在本 writer CI 中验证（e2e 用 connector 自带 mock
  Kafka sink）；connector 侧 feat 由 connector 工作流覆盖。
- 磁盘缓存未实现（SPK-04 推迟）；B/C 期间丢数据是**预期行为**，不计作缺陷。
- 真实 SIGKILL/断电压力、长时间队列打满、live netns/宿主 UDS 权限
  （SELinux/AppArmor）未做压测；留待 WP7/SPK-04 联调。
- C 恢复依赖状态文件；文件缺失时 writer 保持 C 到 Zeek 重启（不冒险写数据）。
- 跨 stream 全局顺序不承诺；同 stream 在重连/半帧重发时可能重复，这是
  **at-least-once** 的预期结果（§11.3）：同一 payload 可能以不同 `event_id`
  产生多条 envelope，`probe_id:event_id` 无法去跨连接重复。下游必须接受重复，
  或用报文级键去重。协议增加稳定 record_id 列为未来工作。
- 审计写到 stderr 是同步的：stderr 管道阻塞时会阻塞 sender 或 `DoFinish`；
  `enqueue()` 不受影响（§11.3）。
- 镜像运行时沿用基础镜像默认用户（root，Dockerfile 未加 `USER`）；非 root
  运行需要部署侧提供可写的日志目录与 `/run/probe`，live capture 另需
  `CAP_NET_RAW`（§11.1）。
- 本轮未启用 TSan、插件 clang-tidy、额外 sanitizer 或 `-Werror` 作为 writer
  门禁（ASan/UBSan 已有）；列为后续加固项，不阻塞本 PR。
- connector 侧已知问题（本 PR 不修，另行跟进）：C 状态在落状态文件之前先改
  内存态；C 下优雅停机发 `CONNECTOR_STOPPING`；空闲连接无周期 ACK；
  `community_id` 缺失时的 FNV-1a 回退 key 与契约 `crc32 mod 4` 不一致。
