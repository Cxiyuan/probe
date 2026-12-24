# SPK-01：自定义 Zeek log writer（WP0 草案）

> 状态：WP0 技术验证草案，**不是已冻结契约**。本文件只用于评审和后续实现，不代表 v1 已完成。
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
- 帧格式（所有整数大端）：

```text
+--------+--------+-----------+----------------+------------------+
| len u32| ver u8 | stream_len| stream (UTF-8) | payload (JSON)   |
|        |        | u16       |                |                  |
+--------+--------+-----------+----------------+------------------+
```

- `len` = 后续字节数（ver + stream_len + stream + payload）；上限 1 MiB，超限拒绝并审计。
- `payload` = 单条 Zeek JSON 记录，不含换行；writer 不拆 JSON，不改变字段。
- 一帧一条记录；同一 stream 内保持 Zeek 写出顺序；跨 stream 不承诺全局顺序。
- 连接建立后不握手；connector 通过读取帧识别版本。版本不匹配时关闭连接并记录原因。
- 不在协议里放 Kafka topic/partition；由 connector 根据 stream/event 映射。

## 5. 写路径与线程模型

- 以 Zeek C++ 插件实现 `logging::WriterBackend`（需在 Zeek 构建侧编译；具体打包在 WP0 验证）。
- `Write()` 在 Zeek logging 线程调用；不得执行阻塞 connect/磁盘 IO。
- 每 stream 一个有界队列 + 独立发送线程；队列上限按条数/字节双限，配置项在 WP0 定。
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
| UDS 写部分成功/断连 | 保留未完成帧，重连后重发或丢弃（按 WP0 决策） | connector 不可用则缓存 | 记录半帧/重连 |
| **Kafka 不可达（connector 仍活着）** | **不缓存**；由 connector/控制器停业务 | **否** | 由 connector/BFF 上报 |
| 缓存盘满 | 覆盖最旧或丢弃并审计（SPK-04 定） | 是 | 必须审计 |
| 磁盘 IO 错误/权限错误 | 停止缓存写入，保留直写尝试；上报 | 否（无法写） | 错误日志/健康状态 |

关键边界：writer 只能根据“connector 是否可用”决定是否缓存；**不能把 Kafka 不可达误判为 connector 崩溃**。connector 必须在 Kafka 不可达时通过控制面/健康状态触发停业务，而不是让 writer 继续写缓存。

## 7. 与缓存目录的接口

- 缓存由 writer 直接写 `/xbits/data/cache/kafka-logs-push/zeek/<stream>/`，还是由独立 relay 写，WP0 需二选一并说明：
  - A. writer 直接写缓存（少一个进程；writer 需处理 manifest/fsync）。
  - B. writer 只写 UDS；connector 不可用时由本地 relay 接收并落缓存（writer 更简单，多一个组件）。
- 缓存格式需与 UDS 帧一致或可转换；必须有 `event_id`/sequence，支持恢复去重。
- 缓存只保留待投递事件，不是查询库；投递后删除。
- 原子写/manifest/fsync/权限/加密/清理在 SPK-04 细化，本 issue 只定接口。

## 8. 测试计划

### 单元/组件

- 帧编码/解码：长度、版本、stream、1 MiB 上限、截断帧、非法长度。
- 有界队列：满、慢读、丢弃、审计计数。
- 重连：连接拒绝、断连、半帧、重连后顺序。
- 缓存切换：connector 不存在 → 缓存；恢复 → 直写 + 排空；Kafka 不可达替身 → 不缓存。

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
- [ ] 队列/背压/丢弃策略明确，capture 不被反压。
- [ ] connector 崩溃 vs Kafka 不可达的判定接口明确。
- [ ] 缓存写入者（writer vs relay）选定。
- [ ] Zeek 9.0.2 最小集成跑通，或明确未跑通及原因。
- [ ] 形成 FEAT-04 可执行的接口清单。

## 10. 未决问题

1. Zeek 9.0.2 的 WriterBackend 插件 API/构建方式与容器镜像如何集成？
2. UDS 放在宿主/容器共享卷还是 abstract namespace？权限/ SELinux 如何？
3. 半帧重发是否会造成重复？event_id 由谁生成？
4. 队列满丢新 vs 丢旧？是否需要按 stream 优先级？
5. connector 崩溃缓存由 writer 还是 relay 写？两者的事务边界？
6. 多 connector 实例/多 probe 时 UDS 路径如何隔离？
