# probe 控制面契约 contract-v1.5.0（FEAT-06a）

> 范围：FEAT-06a（issue #72 的配置/健康/控制契约基础切片）。
> 状态：additive（加法）版本；v1.4.0 的端点、字段名与类型全部保留。
> 决策依据：ADR-0001 D8.1（控制面 contract v1.5.0/BFF 范围）、D12（probe 是传感器）、
> D13/D8.3（Kafka egress 与故障状态）。本文件不入 `docs/`，只随 `src/` 交付。

## 1. 版本与兼容性

- `probe::kContractVersion` 由 `contract-v1.4.0` 升为 **`contract-v1.5.0`**；
  `probe --version`、启动日志与 `/api/v1/health.contract` 同步。
- 本版本**只新增**字段/配置段，不删除、不重命名、不改变既有字段类型和语义。
- 旧配置文件（没有 `connector_state` 段）可直接启动，新段取内置默认值。
- BFF/UI 需要接受 `contract-v1.5.0`：管理端若对 `health.contract` 做精确匹配
  （`src/manger/tests/test_overview.py`、`ui/src/dev/mock.ts` 等当前写死 v1.4.0），
  需在下一次管理端变更时同步；本 PR 不修改 `src/manger/`、`ui/`。

## 2. 配置：新增顶层 `connector_state` 段

```json
{
  "connector_state": {
    "enabled": true,
    "state_file": "/run/probe/egress/connector-state.json",
    "stale_ms": 5000
  }
}
```

| 键 | 类型 | 默认值 | 校验 |
| --- | --- | --- | --- |
| `enabled` | bool | `true` | 关闭时不读取状态文件，健康报 `unknown` |
| `state_file` | string | `/run/probe/egress/connector-state.json` | 绝对路径、无控制字符、不得以 `/` 结尾、最长 4096 B；`enabled=true` 时不得为空 |
| `stale_ms` | uint | `5000` | `[100, 3600000]` |

约束：

- 未知键拒绝（`connector_state` 内与根对象均沿用现有 `only_keys` 校验）。
- `--check-config` 只解析/校验，不创建目录、不读取状态文件、不建库、不要求 root。
- `config_to_json`（`--print-config`、`GET /api/v1/config/effective`）包含该段；
  默认配置生成结果与内置默认值完全一致（CI `runtime-verification` 全量断言）。
- **不复制** connector 的 Kafka 阈值/凭据配置（仍归 connector 的
  `probe.*`/`kafka.*`/SASL 环境变量）；probe 只观测其状态文件。
- **不新增** Suricata 专属配置（FEAT-03/06b 负责）。

## 3. `GET /api/v1/health`（保留 + 加法）

保留的顶层字段（名字/类型/语义不变）：`status`、`version`、`contract`、
`uptime_ms`、`spool.{state,degraded}`。

新增顶层 `modules` 对象：

### 3.1 `modules.capture`

| 字段 | 说明 |
| --- | --- |
| `state` | 固定 `running`（端点只在 probe 进程存活时提供；06a 不含独立 capture watchdog） |
| `interface` | 运行期抓包接口名（来自 `capture.interface`） |
| `captured` / `matched` / `filtered_out` / `accepted` / `queue_drops` / `all_down_drops` | 与 `/api/v1/stats` 同名的 `{packets,bytes}` 计数 |

### 3.2 `modules.flow`

| 字段 | 说明 |
| --- | --- |
| `state` | 固定 `running`（流分类器随进程启动） |
| `active_flows` / `deny_cache_entries` | 流表 / deny cache gauge |
| `buffered_fragments` / `buffered_fragment_bytes` | 分片缓存 gauge |
| `new_flows` / `hits` / `denied` / `deny_cache_hits` / `deny_cache_evictions` / `timeouts` / `evictions` / `capacity_drops` / `internal_errors` / `no_snapshot` / `dispatch_errors` / `malformed_frames` | 与 stats 同名计数 |
| `fragments.{buffered,released,dropped,overflows,timeouts}` | 分片审计计数 |

### 3.3 `modules.spool`

与 `/api/v1/stats.spool` **同一形状**：`enabled`、`running`、`state`、`degraded`、
`used_bytes`、`max_bytes`、`segment_bytes`、`retention_ms`、`segment_count`、
`current_segment_bytes`、`queue_depth`、`queue_bytes`、`queue_drops`、
`degraded_drops`、`write_errors`、`fsync_errors`、`evicted.*`、`startup.*` 等。
降级/丢弃按原因分开，不与 egress cache 审计混用。

### 3.4 `modules.zeek`

| 字段 | 说明 |
| --- | --- |
| `state` | `EngineState`（`available` / `peer_down` / `local_missing` / …） |
| `local_veth` / `peer_veth` | 配置的 veth 名 |
| `available` | `state == available` 的布尔快捷方式 |
| `detail` / `checked_at_ms` | 最近一次 health check 的人读说明与时间（仅诊断） |
| `sent` / `send_errors` / `unavailable_drops` / `mtu_errors` | `{packets,bytes}` 计数；`mtu_errors` 仍单列，不计入 `send_errors` |

### 3.5 `modules.connector`（状态文件观测）

来源：connector 原子写的单行 JSON（`src/connector/DESIGN.md` §5）：

```json
{"state":"A|C","epoch":7,"pid":12345,"boot_id":"...","updated_monotonic_ms":123456,"reason":"..."}
```

输出字段：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `enabled` | bool | 是否启用观测（`connector_state.enabled`） |
| `state` | string | `A` / `C` / `unknown` / `unavailable` |
| `stale` | bool | 是否缺少新鲜可信状态（无文件/过期/非法/不可判定均为 `true`） |
| `last_state` | string \| null | 文件里报告过的 `A`/`C`（即使已 stale/不可信） |
| `epoch` | number \| null | connector 状态 epoch |
| `pid` | number \| null | 写状态的 connector PID |
| `updated_at_ms` | number \| null | 由 `updated_monotonic_ms` 与当前时钟推算的 Unix epoch ms（跨 boot 不可比时为 null） |
| `age_ms` | number \| null | 状态文件年龄（`CLOCK_MONOTONIC` 差值） |
| `reason` | string \| null | connector 的脱敏原因（控制字符移除、限长 200 B） |
| `detail` | string | probe 侧的降级/解析说明（限长 512 B） |

判定与降级（任何情况都不得让健康端点失败，HTTP 始终 200）：

| 场景 | `state` | `stale` | 说明 |
| --- | --- | --- | --- |
| 合法且 `age_ms <= stale_ms` | `A`/`C` | `false` | 采信 |
| 文件不存在 | `unavailable` | `true` | connector 未部署/未启动 |
| 打开/读取失败、路径不是普通文件（含 FIFO/目录） | `unavailable` | `true` | 权限/路径错误；FIFO 用 `O_NONBLOCK` 打开，不得阻塞 API |
| 文件 > 8192 B、嵌套 > 32 层、非法 JSON、缺字段 | `unknown` | `true` | 解析边界（8192 B 本身可接受） |
| 文件含 raw NUL 字节（含“合法 JSON + NUL + 垃圾”） | `unknown` | `true` | vendored nlohmann 把 NUL 当 `end_of_input`，必须在 parse 前拒绝 |
| 状态文件任意位置含 raw 非法 UTF-8（ill-formed/overlong/surrogate/>U+10FFFF/截断） | `unknown` | `true` | lexer 在 parse 阶段拒绝，整份文档无效，`reason=null` |
| `age_ms > stale_ms` | `unknown` | `true` | 旧 A/C 不再采信 |
| `updated_monotonic_ms` 在未来 | `unknown` | `true` | 时钟异常 |
| `boot_id` 与本机不匹配 | `unknown` | `true` | 重启后的旧文件 |
| `connector_state.enabled=false` | `unknown` | `true` | 显式关闭观测 |

读取边界：只接受普通文件（`O_NONBLOCK`，避免 FIFO 阻塞 API 线程）、上限 8 KiB
（恰好 8192 B 可接受，8193 B 起降级）、parse 前拒绝 raw NUL、做嵌套深度护栏、
解析使用 `third_party/nlohmann/json.hpp` 的 `allow_exceptions=false`；读取/解析异常
按 30 秒限频写 warn 审计日志，文件不存在不写日志（避免 connector 未部署时刷屏）。
状态文件内的字符串由解析器保证 UTF-8 合法：任意位置含 raw 非法 UTF-8 即整份
文档无效（`unknown`、`reason=null`）。probe 自己生成/回显的字符串（`detail`、
`reason`、审计日志等）在输出前经完整 UTF-8 校验脱敏（overlong/surrogate/
>U+10FFFF/截断均替换为 `?`），响应序列化另用 `error_handler_t::replace` + 兜底，
任何读取错误都不得变成 500。

### 3.6 `modules.kafka`（控制状态派生，不是 broker 探活）

| 字段 | 值 |
| --- | --- |
| `state` | connector `A` → `available`；`C` → `unavailable`；其它 → `unknown` |
| `business` | `A` → `running`；`C` → `stopped`；其它 → `unknown` |
| `derived` | 固定 `true` |
| `source` | 固定 `connector_control_state` |
| `detail` | 固定说明“非真实 Kafka broker 探活” |

**不得**把该字段当作真实 Kafka 探活结果；真实 metadata/admin 探活、C 状态停
capture/Zeek/Suricata/spool 的动作属于 FEAT-06b，未在本版本实现。

### 3.7 `modules.suricata`

**06a 不返回该键**（不伪造状态）。FEAT-03/06b 接入 Suricata 状态机后再以加法加入。

## 4. `GET /api/v1/stats`（保留 + 加法）

保留：`uptime_ms`、`captured`、`matched`、`filtered_out`、`accepted`、
`queue_drops`、`all_down_drops`、`rates.captured`、`engines[]`、`flow`、`spool`。

新增：

- `connector`：与 `health.modules.connector` **同形状**的控制态摘要
  （`state`/`stale`/`epoch`/`updated_at_ms`/`age_ms`/`reason`/`detail`/`last_state`）。
- `kafka`：与 `health.modules.kafka` 同形状的派生摘要。

不把 connector 内部计数器伪造成 probe 计数；stats 只展示控制态与新鲜度。

## 5. BFF / 管理端边界（D8.1/D12）

- BFF 只承载：运行状态、配置、健康、升级、日志；可展示 connector/Kafka
  健康度、积压、最近错误（脱敏）。
- **不做**安全告警展示/查询、告警内容、规则命中详情、跨层关联；这些归分析平台。
- 本版本不新增告警查询/展示 API，不新增平台消费/关联。
- `GET /api/v1/health` 在 Kafka 不可达（connector `C`）时仍返回 200；
  管理面可用性不受影响。
- BFF/UI 需要接受 `contract-v1.5.0`（当前管理端测试/前端 mock 仍写死 v1.4.0，
  见第 1 节；本 PR 按要求不修改管理端）。

## 6. 明确不在本版本（06b / 后续）

- Suricata 容器、EVE 摄取、`modules.suricata` 状态与字段。
- Kafka 故障 C 状态下的动作：停 capture/Zeek/Suricata/pcap spool、自动拉起、
  真实 metadata/admin 探活、阈值配置。
- connector 进程崩溃缓存、combined watermark、恢复去重等（SPK-04/WP5 后续）。
- 平台联调、告警展示、真实 Kafka 消费验证。

## 7. 验收与证据（本 PR）

- 配置：默认值、范围、未知键、旧配置启动、`--check-config` 无副作用、
  `config_to_json` 包含新段（`src/framework/tests/test_framework.cpp`）。
- 健康：无状态文件、合法 A/C、非法 JSON、NUL 后缀、截断多字节、raw 非法 UTF-8
  （ill-formed/overlong/surrogate/>U+10FFFF → 整份 `unknown`、`reason=null`）、
  8192/8193 边界、深嵌套、目录/FIFO、probe 生成 `detail` 含非法 UTF-8 仍 200
  且脱敏、过期 stale、超大文件、读取失败、boot_id 不匹配、reason 脱敏；端点始终
  200 且字段可解析（`tests/unit/api/api_test.cpp`）。
- 统计：新增 `connector`/`kafka` 且旧字段不回归。
- CI：`build-test`（单元/集成）、`runtime-verification`（真实 root 启动 +
  状态文件 A/C/过期/非法/缺失场景断言）、`contract-tests`、`connector-e2e`、
  `connector-image`、clang-tidy、sanitizer 等既有 job 不回归。
