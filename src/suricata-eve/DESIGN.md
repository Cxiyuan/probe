# SPK-02：Suricata 8.0.8 EVE 输出与故障缓存验证（WP0 草案）

> 状态：WP0 技术验证草案，**不是已冻结契约**。
> 关联：issue #63 / ADR-0001 第 4.8、4.10.2 节。
> 约束：所有构建/测试走 GitHub Actions，本地不编译。

## 1. 背景

Suricata 作为 sidecar 消费与 Zeek 相同的流级筛选副本；EVE alert 经 connector 进入 Kafka。已知风险：

- EVE 输出目标通常是启动配置，**不能假设运行时可从 `unix_stream` 热切到 file**。
- connector 崩溃时若要求 Suricata 写本地缓存，需要常开 file/dual-output/relay 或接受丢告警。
- 缓存只应覆盖 alert，不是 Suricata 全量日志；不能改变 Zeek 不落盘的正常路径。
- Kafka 不可达时整个 Suricata 业务已停，不进入缓存路径。

## 2. 目标

在 Suricata 8.0.8 上给出可复现的 EVE 输出矩阵和选型结论，为 FEAT-03 的启动配置、健康检查和失败降级提供依据。

## 3. 非目标

- 不做 inline 阻断/流量修改。
- 不做完整 EVE 日志落盘。
- 不实现 Kafka producer；只定义 alert 到 connector 的本地接口。
- 不验证平台侧 EVE 消费。

## 4. 待验证能力

| 能力 | 必须回答 | 不能假设 |
| --- | --- | --- |
| `unix_stream` 主输出 | connector 不在/慢读/断连时 Suricata 行为 | 不会阻塞/不会丢 |
| 多 EVE 输出 | 8.0.8 能否同时输出 UDS + file | 配置可写不等于运行可用 |
| 运行时切换 | UDS ↔ file 是否可热切 | 不能按“可热切”写验收 |
| file 常开 + tail | 文件轮转、延迟、重复、删除语义 | tail 不丢/不重 |
| 本地 relay | Suricata → relay → connector，relay 落缓存 | relay 不引入新故障点 |
| 缓存盘满 | alert 缓存满/IO 错误行为 | 不会拖垮 Suricata |
| 重启恢复 | Suricata/connector 重启后的连接与文件恢复 | 自动重连一定成功 |

## 5. 候选方案

### A. `unix_stream` 主输出（首选验证）

- Suricata EVE 输出到 UDS，connector 为 server。
- 优点：低延迟、无常规落盘、与 Zeek writer 的 UDS 运维面一致。
- 风险：connector 崩溃时无缓存；需要额外机制（常开 file/relay）才能满足“connector 崩溃缓存”。

### B. 常开 file + connector tail

- EVE 同时/改为写 file，connector tail 文件。
- 优点：connector 崩溃时 alert 自然留在文件。
- 风险：正常路径落盘（只允许 alert，不是全量日志）；轮转/重复/延迟/磁盘上限；需要严格清理。
- 若采用，必须明确“这是 alert 缓存，不是 Suricata 全量日志落盘”。

### C. 本地 relay

- Suricata → UDS → relay；relay 在 connector 不可用时写缓存，恢复后转发。
- 优点：Suricata 配置稳定；缓存责任集中。
- 风险：多一个进程/故障点；relay 自身崩溃需处理；与 Zeek writer 缓存接口可能重复。

### D. 接受故障时丢告警

- 不满足“connector 崩溃缓存”的要求；只能作为明确降级，不可写成已实现缓存。

## 6. 建议的验证配置（草案）

```yaml
# 仅用于 WP0 实验，不是最终配置
outputs:
  - eve-log:
      enabled: yes
      filetype: unix_stream
      filename: /run/probe/suricata-eve.sock
      types:
        - alert
```

- 只开 `alert`，不开全量 eve 类型；避免把 EVE 当全量日志。
- 文件方案实验路径：`/xbits/data/cache/kafka-logs-push/suricata/alerts/`（仅 alert）。
- 8.0.8 是否支持多 `eve-log` 输出、`unix_stream` 与 file 并存，按实测记录，不凭文档猜测。

## 7. 测试矩阵

| 编号 | 场景 | 观测 |
| --- | --- | --- |
| E1 | connector 不在，Suricata 启动 | 启动成功/失败；是否阻塞；日志 |
| E2 | connector 运行中被杀 | Suricata 是否继续；UDS 错误；是否丢 alert |
| E3 | 慢读（不 read/小缓冲） | Suricata 线程/队列/丢包；是否影响 capture |
| E4 | connector 重启 | 自动重连时间；重复/缺口 |
| E5 | 多输出 UDS + file | 是否同时收到；顺序/重复 |
| E6 | 运行时切 file | 是否需要重启；失败表现 |
| E7 | file 轮转/删除 | tail 行为；重复/丢失 |
| E8 | 缓存盘满/只读 | Suricata 是否阻塞/退出；审计 |
| E9 | Kafka 不可达（connector 活着） | 业务停止路径；确认不写 alert 缓存 |

## 8. 结论模板

WP0 完成后必须填写：

- 8.0.8 支持/不支持的多输出与热切换结论（附证据）。
- 选定方案（A/B/C/D）及理由。
- connector 崩溃时 alert 缓存是否可验收；若不可，明确降级。
- Kafka 不可达时“不缓存”的验证结果。
- 对 FEAT-03 的配置/健康/测试要求。
- 未验证项清单；不得把未验证写成已支持。

## 9. WP0 退出标准

- [ ] 至少完成 E1–E4；E5–E8 按能力选择并记录。
- [ ] `unix_stream` 无读者/慢读/断连行为有实测。
- [ ] 多输出/热切换有“支持/不支持/未验证”结论。
- [ ] 缓存只覆盖 alert，路径/上限/清理明确。
- [ ] 明确 Kafka 不可达不进入缓存。
- [ ] 给出 FEAT-03 可执行的配置和失败处理。

## 10. 未决问题

1. 8.0.8 是否允许同一 `eve-log` 多输出？还是必须多个 `outputs` 项？
2. UDS 路径在容器/宿主之间如何共享？权限/SELinux？
3. alert 缓存文件轮转由 Suricata 还是 connector/relay 负责？
4. EVE 时间戳/事件 id 是否足以做恢复去重？是否需要 connector 补 event_id？
5. 如果只能“接受丢告警”，产品是否接受？需用户/评审确认，不能自行降级。
