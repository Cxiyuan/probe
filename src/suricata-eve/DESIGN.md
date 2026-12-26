# FEAT-03 WP4：Suricata 8.0.8 sidecar（spool → EVE alert → connector UDS）

> 状态：v1 实现说明（分支 `feat/suricata-sidecar`，issue #69）。
> 关系：输入目录契约见 `src/modules/spool/DESIGN.md` §9；EVE 消费方契约见
> `src/connector/DESIGN.md` §3（SPK-02）；架构决策见 ADR-0001 D1/D2/D13。
> 约束：所有构建/测试走 GitHub Actions，本地不编译；**本文只写实测或源码可证的结论**，
> 未实测项显式标注“未验证”。

## 1. 定位与架构

```
capture → FEAT-01 流级筛选副本 → pcap spool（FEAT-02）
        → ready 硬链接目录（本 WP4 probe 侧交接）
        → 独立 Suricata 8.0.8 容器：-r <ready> --pcap-file-continuous
        → EVE（仅 alert，community-id）→ unix_stream
        → probe-connector（UDS server）→ Kafka
```

- Suricata 是**独立 sidecar 容器**，不进入 probe 进程，不是 Engine：`Engine` 仍只有
  `zeek`，`kEngineCount`/dispatch 不改（ADR D1/D2）。
- 只做 IDS：不开 `-i`/AF_PACKET、不做 inline/IPS/NFQUEUE/eBPF/tc；输入的 pcap 是
  FEAT-01 筛选后的副本，不是原始链路。
- 只输出 alert：EVE 唯一 output 是 `eve-log`，唯一 `types` 是 `alert`；不落全量日志，
  不开 fast/http-log/tls-log/pcap-log。
- 目录消费：entrypoint 固定 `suricata -c <config> -r <PCAP_DIR> --pcap-file-continuous
  -l <LOG_DIR> --init-errors-fatal --pidfile <RUN_DIR>/suricata.pid`。
- 非 root（USER mode）下 Suricata 的 `SetupUserMode()` 会**无视 yaml 的
  `default-log-dir` 并把日志目录强制改为 `.`**；只读 rootfs 下 cwd 不可写，运行期直接
  `E: The logging directory "." ... is not writable` 退出（`-T` 预检不触发该校验，所以
  只有真正启动才暴露，CI 首轮即因此失败）。因此 entrypoint 对 `-T` 与运行期都显式传
  `-l "${LOG_DIR}"`。
- 未显式配置 `threshold-file` 时 Suricata 读编译期默认 `/etc/suricata/threshold.config`
  （基础镜像内 root-only），非 root 每次启动都报 `Permission denied` 警告；本镜像把
  `threshold-file` 固定到内置空文件 `/opt/probe-suricata/threshold.config`。

## 2. 固定输入（禁止浮动 tag）

`docker/suricata/versions.env` 是唯一版本源，CI 先校验再构建：

| 输入 | 固定值 |
| --- | --- |
| 基镜像 | `jasonish/suricata:8.0.8@sha256:d5a3a178…2bda2c3`（manifest list；amd64 `sha256:a8277a84…896be1f`） |
| Suricata 源码 | tag `suricata-8.0.8`，commit `89d2ac5e371873c32c8acbd7a02170a99c39bb0c`，官方 release tarball（`SURICATA_SOURCE_TARBALL_URL`）sha256 `bb56bbae…6a24a8f` |
| ET Open 规则 | `…/open/suricata-8.0.8/emerging.rules.tar.gz`，检索日 2026-12-25，整包 sha256 `25becb71…c65ab`（检索时快照；整包上游每日滚动，CI 不重验整包，只验 vendored 子集） |
| 内置规则子集 | 仅 sid 2049400（BSD 许可），`docker/suricata/rules/probe.rules` sha256 `25dd1d27…3efa550` |

- 选官方 `jasonish/suricata` 镜像而不是本地源码编译：可复现、无浮动 tag；CI 从官方
  release 下载源码 tarball 校验 `SURICATA_SOURCE_TARBALL_SHA256`，并用
  `docker buildx imagetools` 校验基础镜像 linux/amd64 manifest digest
  （`BASE_IMAGE_AMD64_DIGEST`）。源码 commit/tarball 用于 provenance 与排障，
  不在 CI 重编译。
- ET Open 包每日滚动，因此**只 vendor 一条 BSD 许可规则**用于自检/回归，不把整包
  固化进镜像；`ET_OPEN_PACKAGE_SHA256` 是检索时快照（provenance），CI 不重验整包，
  只强制 vendored 子集的 sha256 与 SID。生产要完整 ET Open 时，由 ops 以只读卷覆盖
  `/opt/probe-suricata/rules/` 并固定校验和；GPL 许可 sid 不随镜像分发。
- 许可：镜像 = Suricata GPL-2.0-only + ET 子集 BSD-3-Clause，见镜像 OCI label 与
  `docker/suricata/rules/ET-OPEN-LICENSE`。

## 3. 目录交接契约（probe spool 侧）

spool 段目录（默认 `/xbits/data/spool`，0700）**不挂载**进 Suricata 容器；容器只挂
交接目录（默认 `/xbits/data/spool-ready`）。完整契约见 `src/modules/spool/DESIGN.md`
§9，这里列对外可见的部分：

- 每个完整段（`fsync` + `close` + `rename` 之后）在 ready 目录建立**同名硬链接**；
  `.pcap.part` 永不出现——Suricata 目录模式不递归、且会把顶层任意普通文件当 pcap
  打开，所以 `.part` 不能靠“扩展名过滤”来挡，只能靠生产者不暴露。
- 链接前显式设置 mtime = 段关闭时间，并保证逐段**严格单调**（纳秒级，同值 +1 µs）：
  Suricata 8.0.8 的 `CompareTimes` 比较 `tv_sec` **和** `tv_nsec`，且跳过
  `mtime <= last_processed` 的文件；不显式设置会让同秒完成的段被永久跳过。
- 文件权限 0640、group = `spool.handoff_gid`（默认 10001，与两容器 uid 一致）；
  ready 目录 2770（setgid、root:handoff_gid），quarantine 子目录 2770。
- 生命周期仍归 spool：保留窗口/预算淘汰**先删 ready 链接再删 spool 文件**；
  不改变 FEAT-02 的 retention/budget/审计口径。
- probe 重启时对账：spool 有段而 ready 缺链接 → 补链；ready 有链接而 spool 已无段 →
  删除残留；quarantine 中的段名（含 `.N` 后缀）永不重链（防坏文件重放循环）。
- 链接失败不回滚段，按周期扫描重试并记 spool WARN；spool 仍按原语义保留/淘汰。
- 默认 `spool.handoff_enabled=false`，保持 FEAT-02 行为；部署显式开启。

已知限制（不是“已解决”）：

- 坏 pcap 被容器 **rename** 到 `quarantine/`（同一 inode 的另一个名字）：段被 spool
  淘汰前仍计入 `used_bytes`；淘汰删除 spool 段后 `used_bytes` 释放，但 quarantine
  名字仍占文件系统空间，直到容器按 `QUARANTINE_MAX`（默认 256 个文件）清理或人工
  清理。因此淘汰后 `used_bytes` 会低估真实占用，而 `min_free_bytes` 低水位仍能看到
  真实占用。生产建议调小或监控 quarantine 目录；这是有界、可审计的降级，不是缓存。
- 交接目录与 spool 目录必须同文件系统（硬链接）；不同盘时 spool 启动直接
  `unavailable` 并给出明确错误，不逐段失败。

## 4. 容器运行契约

镜像 `probe-suricata`（`docker/suricata/Dockerfile`）：

- 非 root：uid/gid 10001；`--read-only` 兼容，只写挂载的
  `/var/log/probe-suricata`、`/run/probe`、`<PCAP_DIR>/quarantine`；
  `--network none` 可运行（唯一输出是本地 UDS）。
- 入口 `entrypoint.sh`：
  1. 预检目录可读写、config 可读，执行 `suricata -T --init-errors-fatal`；
  2. 强制规则数 ≥ `MIN_RULES`（默认 1），空规则/规则错误**拒绝启动**，绝不空跑；
  3. 启动目录模式，转发 SIGTERM/SIGINT（优雅停机）与 SIGUSR2（规则重载）；
  4. `tail -F` suricata.log，把 `Failed to init pcap file <path>, skipping` 的文件
     移入 `<PCAP_DIR>/quarantine/`（同名存在则加 `.N` 后缀），写
     `/var/log/probe-suricata/quarantine.log`，按 `QUARANTINE_MAX` 清理最旧项。
- 退出码：0 正常（含 SIGTERM 后 Suricata 正常退出）；2 配置/规则校验失败或规则数
  不足；3 环境（目录/权限）错误；4 镜像内缺 suricata；其它为 Suricata 自身退出码。
- HEALTHCHECK 只验证 pidfile 存在且进程存活；**不伪造** EVE 连接/告警健康。
  进程重启/探活策略归部署（compose/k8s）。CI 的 `suricata-image` 会轮询
  `docker inspect .State.Health.Status` 断言其变为 `healthy`。

示例（部署时按需改挂载与资源）：

```bash
docker run -d --name probe-suricata \
  --read-only --network none --cap-drop ALL --security-opt no-new-privileges \
  --user 10001:10001 --memory 1g --cpus 1 --pids-limit 256 --tmpfs /tmp \
  -v /xbits/data/spool-ready:/xbits/data/spool-ready:rw \
  -v probe-run:/run/probe:rw \
  -v probe-suricata-log:/var/log/probe-suricata:rw \
  probe-suricata:8.0.8
```

## 5. EVE 传输契约

- connector 是 UDS **server**，默认 `/run/probe/suricata-eve.sock`；Suricata 作为
  client 主动 connect。socket 目录由 connector 创建为 0755、socket 0660
  （`src/connector/DESIGN.md` §2）；两容器共享 `/run/probe` 卷。
- 连接数：默认 `runmode: autofp` 下 EVE 输出上下文是**每 detect 线程一份**，
  因此 Suricata 会建立最多 `ncpus-1` 条并发 EVE 连接（容器内 `sysconf` 看到的
  核数）；connector 按连接独立 accept/reader（`src/connector/src/inputs.cpp`），
  重连与丢弃也按连接独立。部署不要假设只有一个 EVE 连接。
- uid 方案：Suricata 容器 10001:10001；connector 镜像的 ops 用户 uid 也是 10001，
  socket 属主 10001 → 按属主权限（0660 的 owner 位）连接；不依赖补充组。
  若部署改 connector uid，必须同步 `spool.handoff_gid`/运行卷属组，否则要么读不到
  pcap（0640），要么连不上 socket。
- 事件：只允许 `event_type=alert`；每条带 `community_id`（seed 0，与 Zeek 一致）；
  `pcap_filename`（`pcap-file: true`）通常存在但**可能为空**，且只是提示字段。
  **`pcap_filename` 不是可靠关联键**：它来自 Suricata 进程级全局
  `pcap_filename`（`src/source-pcap-file-helper.c`），pcap reader 线程开始读下一个
  文件时覆盖；检测线程滞后时告警会被标成“当前正在读的文件”。E3 背压实测
  （run 51783491140 的 `measurements.json`）：2001 条 alert（2001 个不同 flow）只
  出现 870 个不同 `pcap_filename`；该计数随调度波动，以对应 run 的 artifact 为准。
- 单行 NDJSON，远小于 connector `max_line_bytes=1 MiB`；无应答通道，写失败只能丢弃。
- 去重键（OCSF 事件契约，`src/contracts/ocsf-v1/contract.json` 的
  `event_id.dedupe_key`）：`probe_id:event_id`。它只处理 Kafka 同一 envelope 的重复
  投递；connector 对每条事件生成新 `event_id`（`src/connector/src/envelope.cpp`），
  Suricata 重启重放会产生新的 `event_id`，不能据此去重。`(pcap_filename, flow_id,
  signature_id, ts)` **不是当前契约键**；若要抑制重放，需报文级键（5 元组 +
  alert timestamp + signature_id）或接受重复。（`src/framework/CONTRACT-v1.5.0.md`
  只覆盖配置/健康/统计，其 §6 明确把恢复去重列为后续版本，不是 EVE 事件契约。）
  本 WP 实测两个限制，作为 FEAT-06b/下游实现约束记录：
  1. 如上，`pcap_filename` 在检测滞后时可能指向另一个文件（也可能为空）；
  2. `flow_id` 跨进程不稳定：`FlowGetId` = 时间戳低 16 位 + `flow_hash`，而
     `flow_hash` 使用 `flow_config.hash_rand = RandomGet()`（每进程随机，见
     `src/flow.c`、`src/flow-hash.c`）。R 阶段实测：重启重放时同一 pcap 的 flow_id
     与重启前**零重叠**。
  因此重启重放产生的重复告警**不会**被 `probe_id:event_id` 去重（每条重放事件都有
  新 `event_id`）。下游若要抑制 at-least-once 重复，应使用报文级键（5 元组 +
  alert timestamp + signature_id）或接受重复。
- Suricata 进程内不会重复处理同一文件；**进程/容器重启后目录模式重置
  `last_processed`，会重放 ready 中所有文件（at-least-once）**。connector v1 不去重，
  下游需幂等。

## 6. 实测矩阵（E1–E4）

实测环境：GitHub Actions `ubuntu-24.04`，真实 `probe-suricata:ci` 容器（8.0.8），
`docker/suricata/tests/e2e.py` 生成 pcap 并用 AF_UNIX server 代替 connector。
每次运行的数值写入 artifact `measurements.json`；下表“实测”列取自 CI 运行
[51783491140](https://github.com/Cxiyuan/probe/actions/runs/51783491140)（提交
`90175d6`，全部 job 绿，`suricata-e2e` PASSED）。

| 编号 | 场景 | 结论（实测） |
| --- | --- | --- |
| E1 | connector 不在时启动 | 容器正常启动并处理 a1（`Processed file`）；出现 `Error connecting to socket … (will keep trying)`，alert 丢弃，进程不退出。 |
| E2 | connector 运行中被杀 | c1 的 alert 丢弃且不补发；新 server 起来后 c2 在 **0.8 s** 内送达（含 500 ms 重连节流）。 |
| E3 | 慢读（暂停读 + SO_RCVBUF=2048） | 暂停期间 `Processed file` 平台期 **680/2000**（socket 缓冲 + 4096 packet pool 耗尽）；恢复后 **0.201 s** 内 2001 条 alert（2000 bulk + a2）全部送达，按 5 元组计数每 flow 恰好一条，无丢失/重复。归因实测：2001 条 alert 只有 **870** 个不同 `pcap_filename`（见 §5 全局文件名；该计数随调度波动）。 |
| E4 | connector 启动/重启后重连 | reader 启动后 a2 在 **0.2 s** 内送达；无读者期间的 a1 不补发；4 s 后该 flow 仍只有 1 条 alert；本相位 `pcap_filename` 归因正确。 |
| Q | 坏 pcap（InitPcapFile 失败） | 文件被移入 `quarantine/` 并写 `quarantine.log` 审计；后续 d1 正常告警，容器存活。 |
| R | 容器重启重放 | SIGTERM 退出码 **0**（stop 1.40 s）；2005 个 ready 文件全部重放，每 flow 恰好 +1（共 2005 条），无读者期间的 c1 恢复；重放前后同一 flow 的 `flow_id` 零重叠（§5 随机 hash_rand）；2007 条 alert 只有 **854** 个不同 `pcap_filename`（随调度波动）。 |
| U | SIGUSR2 规则重载 | 转发到 Suricata 后日志出现 `rule reload complete`，容器存活，后续 f1 正常告警。 |

源码级依据（8.0.8，`src/util-logopenfile.c`）：offline/pcap 模式下 Unix socket 写
**不带 `MSG_DONTWAIT`**（阻塞写），live 模式才非阻塞；连接失败时
`Error connecting to socket "…" … (will keep trying)`，重连最小间隔 500 ms；连接
不存在期间的事件计入 `dropped`。这正是 E1/E2/E3 的预期与“无缓存”降级的依据。

## 7. 支持 / 不支持 / 未验证

支持（已在 CI 实测或由 8.0.8 源码路径确认）：

- 目录模式连续消费 + 仅 alert 的 `unix_stream` EVE + community-id + pcap_filename
  （通常带、可能为空；仅提示字段，检测滞后时可能指向别的文件，见 §5）；
- 非 root、只读 rootfs、`--network none`、cap-drop、资源限制下启动与运行；
- SIGTERM 优雅退出（退出码 0）、SIGUSR2 规则热重载；
- 配置/规则错误与 0 规则拒绝启动（退出码 2）；
- 坏 pcap 隔离并继续处理后续文件；
- 重启重放（at-least-once）。

不支持 / 未实现（不得写进验收）：

- connector 崩溃期间的 alert 缓存：**未实现**。当前是无缓存路径，connector 不可用时
  事件被丢弃；这是明确降级（ADR D 方案），不是 file/relay 缓存。
- 多 EVE 输出（UDS + file 并存）、运行时热切 file、EVE 落盘轮转（E5–E8）：未实现，
  也未实测；本镜像配置固定为单一 UDS 输出。
- `pcap-file.delete-when-done`：不使用；文件生命周期归 spool。
- inline/IPS/阻断、Suricata 作为 Engine、probe 进程内嵌 Suricata：不做。

未验证（留待后续 WP 或部署验证）：

- 真实 1 Gbps/高 PPS、长时间运行的吞吐/丢包/内存上限（本 WP 只做功能与背压实测）；
- SELinux/AppArmor 标签、非 10001 uid 的部署组合；
- 慢读超过 socket 缓冲 + packet pool 后的精确丢弃位置与比例（E3 只证明会阻塞并恢复，
  不给出生产丢包率）；
- 多租户/`suricata-update` 规则在线更新；
- Kafka 不可达时“不进入 alert 缓存”的端到端验证属于 connector/FEAT-04 范围，本
  WP 未测。

## 8. 失败语义（部署必须知道）

| 故障 | Suricata 行为 | probe 行为 | 结果 |
| --- | --- | --- | --- |
| connector 未启动 | 启动成功，告警写入失败并丢 | 正常 spool/handoff | 启动窗口的 alert 丢失（无缓存） |
| connector 被杀 | 继续消费，下次写失败后重连 | 不受影响 | 停机期间 alert 丢失；不补发 |
| connector 读得慢 | offline 阻塞写，反压到检测/读取线程 | spool 保留窗口/淘汰照常 | 延迟上升，不伪造丢弃计数 |
| 坏 pcap | `Failed to init pcap file …, skipping`，继续下一个 | spool 段仍在（保留/淘汰不变） | entrypoint 移入 quarantine，审计 |
| 规则/配置错误 | `-T` 非零或规则数 0 | — | entrypoint 退出 2，容器不空跑 |
| 启动时 handoff 目录不可用/跨盘/非目录/不可写 | — | spool `unavailable`（start 失败），capture 继续 | 明确错误日志，不静默生成无人消费的副本；修复配置/挂载后需重启 probe 才重建 handoff |
| 运行期链接失败（EACCES/ENOSPC/只读等） | — | 段不回滚、不丢成功计数；按 `recovery_interval_ms` 重试，`handoff_errors` 计数 + 30 s 限频 WARN | spool 仍 normal；期间新段可能缺 ready 链接（sidecar 看不到），不静默回滚 |
| 运行期 ready 链接删除持续失败 | — | 淘汰持续推迟（每周期重试），`used_bytes` 不释放（记账真实） | 可能持续超 retention/预算；`spool.handoff.errors/last_error` 可见，`modules.suricata` 报 `degraded`（见 spool DESIGN §9） |
| probe 重启 | 已链接文件 mtime 不变 | 对账补链/清残留 | 已处理文件不重复，除非 Suricata 也重启 |

## 9. 健康与指标（与 FEAT-06 的边界）

- 本 WP 只交付容器 HEALTHCHECK（进程存活，见 §4），不伪造 EVE 连接或告警计数。
- probe 侧可验证的部分：spool 是否可写、handoff 是否建立（日志
  `spool: handoff reconcile …` 与 `spool: cannot create handoff link …`）、spool
  state/degraded 既有字段。
- FEAT-06b 已按“只增字段”补齐（contract-v1.5.0，见
  `src/framework/CONTRACT-v1.5.0.md` §3.3/§3.7）：
  - `spool.handoff.{enabled,dir,linked_segments,pending_links,errors,last_error}`，
    同时出现在 `/api/v1/stats.spool.handoff` 与
    `/api/v1/health.modules.spool.handoff`；
  - `modules.suricata.{enabled,state,handoff,container,detail}`。`container` 固定
    `not_observed`；`state` 只由 `suricata.enabled`、handoff 配置/计数、业务状态
    派生，**不是进程存活探针**；`misconfigured` 表示 enabled 但 handoff 关闭。
  - 业务因 Kafka C 停止时 `modules.suricata.state=stopped`（feed 暂停），probe
    不 kill/重启容器；恢复后自动继续 handoff。
- connector `inputs.suricata`（EVE 连接状态、收到/丢弃行数、最近事件时间）仍归
  connector 的健康端点，不进 probe API，也不在本 PR 范围内。

## 10. 测试与 CI

- `suricata-image`（GitHub Actions）：校验 versions.env 的 SHA-256/digest 格式与
  Dockerfile/规则 pin → 下载官方 release 校验 `SURICATA_SOURCE_TARBALL_SHA256` →
  `docker buildx imagetools inspect` 校验 linux/amd64 manifest digest →
  `docker build` → `suricata -V`/`id` 断言 → `--read-only --network none
  --cap-drop ALL --user 10001:10001` 下 `--check` → 空规则/坏规则/缺配置退出码
  2 → 后台启动并轮询 `State.Health.Status` 断言 `healthy`、SIGUSR2 重载、
  SIGTERM 退出码 0。
- `suricata-e2e`（GitHub Actions，真实容器）：生成 pcap 命中 ET sid 2049400，AF_UNIX
  server 收 EVE；断言仅 `event_type=alert`、含 community-id、无 flow/stats；按每文件
  唯一的 5 元组（client port）断言 E1–E4、quarantine、重启重放、SIGUSR2 的投递/
  去重/重放各一次（不用 pcap_filename，见 §5）；重启断言 SIGTERM exit 0 且同一
  flow 重放前后 `flow_id` 零重叠；输出 `measurements.json` 与容器日志 artifact。
- `connector-e2e`：覆盖 2 条并发 EVE UDS 连接同时写入（Suricata autofp 每 detect
  线程一条连接）；autofp 下 ncpus-1 条的生产并发规模未单独压测。
- probe 单测（`tests/unit/spool/spool_test.cpp`）：handoff 可见性/权限/mtime 单调/
  淘汰顺序/启动对账/链接失败重试/默认关闭/跨盘失败；`.part` 永不出现在 ready 顶层。
- 本文未测项不得写成已支持；新增能力必须先在 CI 实测并更新 §6/§7。

## 11. 未决问题

1. ~~FEAT-06b 的 handoff gauge / connector EVE 连接指标字段命名与契约版本。~~
   已定：handoff gauge 使用 contract-v1.5.0 的 `spool.handoff`/`modules.suricata`
   （§9）；connector EVE 连接指标仍留在 connector 健康端点。
2. 生产完整 ET Open 规则的更新与校验流程（谁负责 `suricata-update`、如何固定
   校验和、GPL sid 许可合规）。
3. 慢读超过 socket 缓冲后的丢弃位置/比例需要压测；当前只证明“会阻塞、恢复后不丢
   已缓冲事件”。
