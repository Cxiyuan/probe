# FEAT-02 WP2：有界 pcap spool 与磁盘预算

> 状态：v1 实现说明（分支 `feat/pcap-spool`，issue #68）。
> 关系：输入语义见 `src/core/flow/DESIGN.md`（SPK-05/FEAT-01）；同盘预算与降级顺序见
> `src/egress/cache/DESIGN.md`（SPK-04 §5）。本文只定义 spool 自己的行为；
> egress cache 的实现与审计属于 WP3。
> 约束：所有构建/测试走 GitHub Actions，本地不编译；本文不写未经实测的性能数字。

## 1. 定位与不变量

- spool 只保存 **FEAT-01 流级筛选后**的副本（`App::flow_forward_callback` 旁路接入），
  不改变原始流量、不影响 flow 决策，也不改变 dispatch。
- 只做最近窗口的故障排查/引擎旁证，不是长期存储，不提供查询/上传 UI。
- capture 线程只做一次有界拷贝入队；写文件、fsync、轮转、淘汰、恢复全部在 spool
  worker 线程。**任何满盘/写失败/权限问题都不得反压 capture**：溢出/降级即丢弃并计数。
- 与 egress cache 同盘，但本模块不读写/删除 cache 的文件；两者的淘汰与审计字段分开
  （见 §5），不得只报一个笼统的 `drop`。

## 2. 文件格式、分段与轮转

- 格式：经典 pcap（little-endian），`LINKTYPE_ETHERNET=1`，global snaplen 262144
  （`capture.snaplen` 的允许上限）。每帧记录 16 字节 record header（墙钟秒/微秒、
  incl_len、orig_len）+ 原始二层帧；时间戳在 capture 线程入队时取 `CLOCK_REALTIME`。
  `FrameView` 不携带原始线长，`orig_len` 与 `incl_len` 相同（均为捕获到的长度）。
- 段名：`spool-<start_unix_ms>-<seq>.pcap`；写入中为 `.pcap.part`。轮转时
  `fsync` → `close` → `rename` 成 `.pcap`。只有完成的 `.pcap` 会被保留策略识别。
- 轮转条件（先到者）：当前段字节数 ≥ `spool.segment_bytes`，或当前段存活时间 ≥
  `spool.segment_interval_ms`。默认 1 GiB / 60 s。
- 时间轮转不依赖新帧：worker 空闲时也按约 250 ms 的维护节拍检查存活时间，超时即
  完成轮转并执行保留/预算淘汰，因此没有流量时段不会长期停留在 `.part` 状态。
- 保留窗口：完整段起始时间早于 `now - spool.retention_ms` 即删除；默认 900000 ms
  （15 分钟）。默认 `spool.max_bytes=120000000000`（120 GB，容量评估见 §3）。
- 目录不存在时按 0700 创建（原始包只允许属主访问），段文件 0600；目录已存在时不改权限。

## 3. 容量估算方法（15 分钟 @1 Gbps）

按“筛选后比例”估算，不把链路全量当 spool 输入：

```
单帧 pcap 开销   = 16 B（record header）
链路线速          = 1 Gbps = 125,000,000 B/s
15 分钟窗口       = 900 s
数据量上限        ≈ 125,000,000 B/s × 900 s × 筛选后比例 + 16 B × 包数
                  = 112.5 GB × 筛选后比例 + pcap 开销
筛选后比例取 1.0  → 112.5 GB；加 pcap 开销与取整余量约为 110–120 GB
```

- 默认 `spool.max_bytes=120000000000`（120 GB）覆盖上述评估，是**配置默认值**，
  不是实测吞吐；真实部署按“目标链路速率 × 筛选后比例 × 窗口”重新计算并写入配置。
- pcap 开销与平均包长相关：pcap 记录头 16 B/包，1 Gbps 下包越小开销占比越高；
  估算时按目标流量的平均包长补一项，不虚构基准测试结果。
- `spool.segment_bytes` 必须 ≤ `spool.max_bytes`（配置层校验），否则无从完成淘汰。

## 4. 磁盘预算、combined watermark 与降级

同盘占用口径（SPK-04 §5）：

```
C = 文件系统容量（statvfs f_blocks × f_frsize）
R = spool.min_free_bytes（OS 预留，默认 10 GiB）
W = C - R                                        # combined watermark
S = min(spool.max_bytes, W)                      # spool 生效上限
K = min(0.20 × C, W - S)                         # egress cache 上限（SPK-04；由 WP3 强制）
不变量：S + K + R ≤ C
```

- 启动时若 `spool.max_bytes + R > C`，记录 `budget_warnings` 审计并把生效上限收紧到 W；
  若 `C ≤ R`，生效预算为 0：启动后直接处于 `disk_low`、不写盘，已有完整段按预算 0
  清理（释放空间给 OS 预留；spool 数据可丢，OS 预留不可侵蚀）。
- 同盘联合预算 `S + K + R ≤ C` 依赖 WP3 对 egress cache 份额 K 的强制与本模块的
  S 收紧共同成立；WP3 落地前这是**依赖说明，不是已验证结论**。本模块只验证自己的
  S 收紧与零预算分支（注入容量），不验证 cache 侧行为。
- spool 自身超过 S：删除最旧**完整**段（budget 计数）；超过保留窗口：删除最旧完整段
  （retention 计数）。当前正在写的 `.part` 段不会被淘汰。
- 生效上限按“已 fsync 完成的段 + 当前段”计量；淘汰只发生在轮转/周期扫描后，因此
  磁盘峰值约为 `S + segment_bytes`（当前段最多再写一个 `segment_bytes`）。默认预留
  R=10 GiB 远大于 1 GiB 段大小；如需严格不触碰 R，可将 `max_bytes` 下调一个
  `segment_bytes`。
- 可用空间低于 R：进入 `disk_low`，停止写 spool、丢弃新帧并计数；不删除 cache 文件，
  也不反压 capture。空间恢复到 ≥ R 后按 `spool.recovery_interval_ms` 自动恢复。
- cache 的降级/淘汰由 WP3 按 SPK-04 §4 先淘汰自己的段（`CACHE_*` 审计），与本模块的
  `evicted.budget/retention`、`queue_drops`、`degraded_drops`、`write_errors` 分开。

降级矩阵（全部不反压 capture）：

| 条件 | 状态 | 行为 | 审计/指标 |
| --- | --- | --- | --- |
| 有界队列满（帧数或字节） | normal | 丢弃新帧，capture 继续 | `queue_drops` / `queue_drop_bytes` |
| 可用空间 < `min_free_bytes` | `disk_low` | 停止写、清空待写队列、丢弃新帧 | `disk_low_events`、`degraded_drops` |
| 建段/写/短写后重试失败 | `write_error` | 删除未完成 `.part`，按 `recovery_interval_ms` 重试；丢弃新帧 | `write_errors`、`short_writes`、`degraded_drops` |
| `fsync`/`close`/`rename` 失败 | `write_error` | 不把段 rename 成 `.pcap`，删除 `.part`；段内已写记录计入降级丢弃 | `fsync_errors`、`write_errors`、`degraded_drops` |
| 目录/权限/只读文件系统（启动） | `unavailable` | 记录错误，进程与 capture 继续 | 健康/`spool.state` |
| 超 `max_bytes` / 超保留窗口 | 不变 | 删除最旧完整段 | `evicted.budget*` / `evicted.retention*` |

短写按 POSIX 语义重试并在 `short_writes` 计数；只有重试后仍失败才算 `write_errors`。
明细日志（写失败/淘汰/删除失败等重复事件）按 30 s 全局限频，避免满盘时刷屏；
状态切换、每个计数器和审计字段不受限频影响，逐条累计。

## 5. 启动恢复（不重复、不破坏已有段）

启动顺序：建目录 → 预算初始化 → 扫描 → 启动 worker。

- 只识别 `spool-<start_ms>-<seq>.pcap[.part]`：
  - `.part`：上次崩溃/停机的未完成段，删除并计 `startup.partials_removed`；
    删除失败时该文件仍计入 `used_bytes` 并登记到周期重试，不虚报已清理；
  - `.pcap`：校验大小 ≥ 24 B 且 pcap magic 正确后纳入保留窗口；校验失败/无法识别
    的文件**保留原样**并计 `startup.files_skipped`（不删除非本模块文件）；
  - 其它文件名一律不动。
- 完整段按 `(start_ms, seq)` 排序，计算总字节并立即执行保留窗口/预算淘汰。
- 新段 `seq = 已见最大 seq + 1`，并用 `O_CREAT|O_EXCL` 创建；已有段从不重写/覆盖。
- 正常停机：停止接收 → 尽力写完队列 → fsync/rename 当前段；失败则删除 `.part`。

## 6. 配置（`spool.*`）

| 键 | 默认 | 范围 | 说明 |
| --- | --- | --- | --- |
| `enabled` | `true` | bool | 关闭时完全不采集副本 |
| `path` | `/xbits/data/spool` | 非空（enabled 时） | 与 cache 同盘 |
| `max_bytes` | `120000000000` | [1 MiB, 1 PiB] | spool 数据总预算 |
| `segment_bytes` | `1073741824` | [64 KiB, 1 PiB]，≤ max_bytes | 按大小轮转 |
| `segment_interval_ms` | `60000` | [100, 3600000] | 按时间轮转 |
| `retention_ms` | `900000` | [1000, 86400000] | 保留窗口 |
| `min_free_bytes` | `10737418240` | [0, 1 PiB] | OS 预留/低水位 |
| `queue_capacity` | `8192` | [1, 1000000] | capture→worker 队列帧数上限 |
| `queue_bytes` | `8388608` | [1 KiB, 1 GiB] | capture→worker 队列字节上限 |
| `recovery_interval_ms` | `1000` | [50, 60000] | 降级恢复探测间隔 |

默认值随 `config_to_json`/默认配置文件/`--check-config`/runtime-verification 全量断言同步。

## 7. 指标与健康（向后兼容的附加字段）

`GET /api/v1/stats` 新增 `spool` 对象（只增字段，不改既有字段）：

- 状态：`enabled`、`running`、`state`（disabled/starting/normal/disk_low/write_error/
  stopped/unavailable）、`degraded`；
- 写入：`frames_written`、`bytes_written`、`write_errors`、`short_writes`、`fsync_errors`、
  `segments_completed`。成功计数只在段 `fsync`+`close`+`rename` 完成后一次性提交：
  记录在 `.part` 期间只体现在 `current_segment_bytes`/`used_bytes`；段被丢弃（写/
  fsync/close/rename 失败）时，段内已写出但未提交的记录转入
  `degraded_drops`/`degraded_drop_bytes`，`used_bytes` 同步回退（删除失败则保留并
  重试），因此成功计数与错误丢弃不会重复或遗漏；段内尚未提交的记录保存在 `.part`，
  可用 `current_segment_bytes` 与文件本身核对；
- 丢弃/淘汰（分开计数）：`queue_drops`/`queue_drop_bytes`、`degraded_drops`/
  `degraded_drop_bytes`（含“段已写出但被整段丢弃”的记录）、
  `evicted.{budget,retention}_{segments,bytes}`；
- 恢复/启动：`startup.{partials_removed,files_skipped}`、`disk_low_events`、
  `disk_recovered_events`、`budget_warnings`；
- 当前值：`used_bytes`、`max_bytes`、`watermark_bytes`、`segment_bytes`、`retention_ms`、
  `segment_count`、`current_segment_bytes`、`current_segment_started_ms`、
  `oldest_segment_started_ms`、`queue_depth`、`queue_bytes`、`free_bytes`、`min_free_bytes`。

`GET /api/v1/health` 新增 `spool.{state,degraded}`：spool 降级不改变 capture 可用性，
但必须能从健康接口解释“为什么没有副本”。

指标只由 spool worker 线程发布（每次批量写入/维护后，空闲时约 250 ms 一次），capture
线程只累加原子计数，因此 `/api/v1/stats` 不会进入收包路径。`unavailable`（启动失败）
没有 worker：启动失败时先发布状态与启动恢复计数，降级期间的丢弃计数在停机摘要中发布。
停机摘要（`format_shutdown_summary`）追加一行 spool 状态、写入量、队列/降级丢弃、
写入错误与按原因分开的淘汰计数，供审计对账。

## 8. 测试与验证边界

- 单测（`tests/unit/spool/spool_test.cpp`）：按大小/时间轮转（含**空闲不提交新帧**
  时的时间轮转与随即生效的保留/预算淘汰）、保留窗口与预算淘汰、队列帧数与
  **字节数**双上限（writer 暂停时 capture 侧仍快速返回）、注入可用空间的
  `disk_low` 暂停与恢复、短写重试、注入容量的 combined watermark 收紧与零预算
  （容量 ≤ OS 预留时启动恢复按预算 0 清理已有完整段）、写失败/fsync 失败/close
  失败/rename 失败降级与恢复（成功计数只在段完成后提交，段内记录转入
  degraded 且 `used_bytes` 回退）、运行期建段 EACCES 与只读目录、`.part` 删除
  失败时占用保留与周期重试、启动恢复（`.part` 清理、保留策略、不覆盖已有段、
  未知文件保留、`.part` 删除失败重试）、目录不存在时按 0700 创建、目录不可用、
  disabled 语义、直接调用模块的范围校验与框架配置层一致、指标计数。
  测试用注入时钟/容量/故障，不依赖真实大磁盘；只读目录用例在 root 下自动跳过。
- 配置测试：默认值、范围校验、`segment_bytes ≤ max_bytes`、未知键拒绝、
  `config_to_json` 全量默认 JSON 断言。
- API 测试：`/api/v1/stats` 的 `spool` 字段与 `/api/v1/health` 的 spool 状态。
- **未验证**：真实 1 Gbps/高 PPS 吞吐、真实磁盘满盘（CI 用故障注入模拟 ENOSPC/fsync/
  close/rename/EACCES，不写虚假实测数字）；同盘联合预算/联合淘汰由 WP3 验证，
  本模块的单测**不构成** combined watermark 已验证的结论。
