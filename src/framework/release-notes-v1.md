# 统一抓包入口 v1

本 Release 由 tag 触发的 CI 在 `linux/amd64` 上构建并运行 ctest 后生成；资产为
`probe`、`probe-connector` 与各自的 `.sha256`。下载后需 `chmod +x probe probe-connector`。
tag push 是唯一发布入口；`workflow_dispatch`（`publish=false`）与改动 release workflow
的 PR 只做构建/测试/打包的 dry-run，不发布、不创建或覆盖 tag。

## v1 交付内容

- C++17 / Linux AF_PACKET 抓包程序，单路 veth 分发给 zeek（v1.4.0 起移除 dpi / suricata）。
- 四元组热加载过滤：源 IP、目的 IP、目的端口、TCP/UDP 协议；支持 `any` 与 IPv4 CIDR；
  单规则四元素 AND、规则间 OR；空规则表默认放行（可配）。
- SQLite 持久化：启动加载、运行期新增/修改/删除同步写库；内存快照原子替换。
- veth ensure（契约 `contract-v1.4.0`）：
  - 默认（宿主 netns）：程序成对创建，只配置本端 MTU/up；对端由引擎侧置 up 并保证 MTU。
  - 配置 `dispatch.engines.zeek.netns` 或 `netns_pidfile`：程序把对端直接建入目标
    netns，并在该 netns 内配置对端 MTU/up；PID 目标经 `nsenter -t <pid> -n` 访问，
    命名 netns 经 `ip -n <name>` 访问。`netns_pidfile` 每次 ensure 重读，容器重启换
    PID 后更新文件即可自愈；目标暂不可用时保持 `local_missing` 且
    `veth_status=netns_unavailable`，进程不退出。
- HTTP/JSON API（仅 `127.0.0.1`）：规则增删改查、veth 七态状态（含 `peer_in_netns`）、
  实时流量统计；`/api/v1/engines` 与 stats 的 engines 数组只有 zeek 一项。
- P1 增补（管理后台依赖，均为加法，`contract-v1.4.0` 不变）：
  - `GET /api/v1/config/effective`：返回启动时合并后的有效配置；启用鉴权时
    `api.token` 脱敏为 `<redacted>`，响应含 `redacted=true` 与 `auth_enabled`。
  - `probe --check-config <path>`：只解析/校验配置（含非空 `PROBE_API_TOKEN` 覆盖），
    不建目录、不建库、不要求 root；合法 exit 0，非法 exit 2。
  - `POST /api/v1/engines/zeek/check`：立即执行一次 `check_once()` 并返回最新引擎状态。
  - 本地 API 可选 Bearer 鉴权：配置 `api.token` 或环境变量 `PROBE_API_TOKEN`（非空覆盖）。
    设置后所有 `/api/v1/*` 请求必须带 `Authorization: Bearer <token>`；默认空值保持无鉴权，
    向后兼容。token 要求 16..512 个可打印非空白 ASCII 字符；建议用环境变量注入，
    避免把 token 写进默认权限为 0644 的配置文件。
- FEAT-02 有界 pcap spool（v1 加法，`contract-v1.4.0` 不变）：
  - 只旁路保存 FEAT-01 流级筛选后的副本（不改变原始流量/flow 决策），默认目录
    `/xbits/data/spool`（0700，段文件 0600），按大小或时间轮转，保留窗口默认 15 分钟。
  - 容量评估默认 `max_bytes=120000000000`（约 120 GB，15 分钟 @1 Gbps 上限评估，
    非实测值）；容量估算方法与部署口径见 `src/modules/spool/DESIGN.md`。
  - 与 egress cache 同盘：combined watermark = 磁盘容量 − `min_free_bytes`；超预算/
    超保留窗口删除最旧完整段，可用空间低于 OS 预留或写/fsync/权限失败时只降级 spool，
    绝不反压 capture；spool 与 cache 的淘汰/丢弃审计字段分开。
  - 启动恢复清理未完成 `.part` 段、校验并保留已有完整段、按保留策略清理，不覆盖/重写；
  - `GET /api/v1/stats` 新增 `spool` 指标，`GET /api/v1/health` 新增 `spool.state/degraded`，
    停机摘要追加 spool 状态、写入、丢弃与按原因分开的淘汰计数；
    配置新增 `spool.*`（enabled/path/handoff_enabled/handoff_dir/handoff_gid/max_bytes/
    segment_bytes/segment_interval_ms/retention_ms/min_free_bytes/queue_capacity/
    queue_bytes/recovery_interval_ms），
    默认配置文件与 runtime-verification 全量默认 JSON 同步。
  - FEAT-03 sidecar 交接（默认关闭）：`spool.handoff_enabled=true` 时完整段额外以硬链接
    出现在 `handoff_dir`（默认 `/xbits/data/spool-ready`，group `handoff_gid`），供独立
    Suricata 容器消费；spool 保留/预算语义不变。契约见 `src/suricata-eve/DESIGN.md`。
- FEAT-06a/06b 控制面（`contract-v1.5.0`，只增字段）：
  - 新增顶层配置段 `connector_state`（`enabled`/`state_file`/`stale_ms`/
    `control_business`，默认开启）与 `suricata.enabled`（默认 false）。
  - `/api/v1/health`、`/api/v1/stats` 新增顶层 `business`：
    `state`（running/stopping/stopped/starting）、`reason`（`kafka_unavailable` 或 null）、
    `since_ms`、`control_enabled`、`last_error`。
  - Kafka C 态动作（D8.3）：connector 状态文件 fresh C 时停止 capture 线程、Zeek 送帧与
    pcap spool（`spool.stop()` finalize 当前段），Suricata feed 暂停但**不 kill 容器**、
    **不缓存、不回放**；fresh A 自动恢复（spool 重启 + capture 重建），恢复失败按 5 s
    重试并在 health 可见。unknown/unavailable/stale 不动作；`control_business=false`
    时只观测。启动即 fresh C 时以 stopped 启动（不建 capture，API 正常）。
  - `modules.capture.state`/`modules.flow.state` 保持 legacy 语义（进程存活期间固定
    `running`，旧客户端断言不破）；新增 `runtime_state` 反映真实线程/业务状态。
    `modules.zeek.state` 仍表示 dispatch veth 链路状态（不代表 Zeek 进程存活）。
  - 新增 `modules.suricata`（只报告 probe 可观测事实：`enabled`、`state`、`handoff`、
    `container=not_observed`、`detail`）与 `spool.handoff`/`modules.spool.handoff`
    （`linked_segments`/`pending_links`/`errors`/`last_error`）。Suricata 容器/EVE
    仍不由 probe 管理或读取。
  - 真实 Kafka metadata/admin 探活与真实 producer 仍不在 v1：Kafka 可用性只来自
    connector 状态文件（v1 mock probe 文件）。
- CI：编译、cppcheck、ctest、gitleaks、actionlint/yamllint、独立非阻塞 veth 探测；
  runtime-verification 覆盖真实 veth 建链、EMSGSIZE、MTU 恢复、netns 直挂与容器重启自愈。

## FEAT-04 WP5：probe-connector（mock Kafka，独立进程）

- 新增独立进程 `probe-connector`：SPK-01 Zeek writer UDS 帧 + SPK-02 Suricata EVE
  `unix_stream`（仅 alert）→ SPK-03 envelope → Kafka producer 抽象；v1 只验收 mock Kafka
  （`<mock.dir>/<topic>.ndjson`），topic 固定为 `probe.zeek.v1` / `probe.suricata.alert.v1`。
- envelope 核心：`event_id`（ULID）、`observed_at`（RFC3339 ms）、
  `community_id`/`zeek_uid`/`flow_id`、分区键 `community_id → probe_id:event_id`；
  OCSF payload 映射由 FEAT-05 mapper 注入，当前为契约允许的 `payload=null` raw fallback。
- 时间契约：`observed_at` 只取来源记录（Zeek `ts` / EVE `timestamp`）；缺失或无法解析时
  按 FEAT-05 契约计数 `*_invalid_timestamp`、审计并丢弃，**不得用接收时刻伪造时间**。
- raw 截断按 FEAT-05 CONTRACT §6.2 由 producer 侧实现：`raw` 序列化超过 64 KiB 时保留
  可容纳字段并写入 `_probe_truncated`/`_probe_raw_bytes`/`_probe_truncated_reason`
  审计键；mapper 不截断。空记录 `{}` 判协议错误（raw fallback 必须非空）。
- A/C 状态机（SPK-04）：状态文件 `/run/probe/egress/connector-state.json` + 控制 UDS
  `connector.ctl`；C 状态数据面逐帧回 `KAFKA_UNAVAILABLE` 且不写缓存；优雅停机在 A 下发
  `CONNECTOR_STOPPING`（writer 按 connector 不可用处理：有界内存队列 + 重连，SPK-04 前
  不落盘、会丢）、在 C 下发 `KAFKA_UNAVAILABLE`。
  状态文件写失败为非致命：计数 `state_file_errors`、仍广播控制 UDS，下一次心跳重试。
- 有界输入队列、显式 BACKPRESSURE/丢弃审计、publisher 重试/退避/丢弃分类；回环健康端点
  `/api/v1/health`（无 payload/告警内容）。
- 交付 `docker/connector/Dockerfile`（多阶段、非 root、healthcheck）；CI 新增
  `connector-e2e`（真实二进制 + mock writer/EVE）与 `connector-image`，并把 connector 纳入
  cppcheck/clang-tidy/ctest/ASan+UBSan。`probe-connector` 随 tag release 交付：与 `probe`
  在同一次 release run 中构建、测试，并作为 `probe-connector` + `probe-connector.sha256`
  资产发布；两者 `--version` 由同一个 `PROBE_VERSION_OVERRIDE=<tag>` 注入，必须等于 tag。
  运行镜像仍由 `docker/connector/Dockerfile` 在 CI 构建，不作为 Release 资产。

## Release 资产与 dry-run

- tag push（`v*`）是唯一发布入口：release workflow 在同一次构建里构建 `probe` 与
  `probe-connector`，跑全量 ctest（含 `connector_*`），校验两者 `--version` 与 tag 一致、
  probe `/api/v1/health` 的 version 与 tag 一致，然后发布 `probe`、`probe.sha256`、
  `probe-connector`、`probe-connector.sha256` 四个资产。
- dry-run：`workflow_dispatch` 的 `publish` 输入默认 false，只构建/测试/打包并把四个文件
  作为 artifact `probe-release-assets` 上传；改动 `.github/workflows/release.yml` 的 PR
  自动触发同样的 dry-run。dry-run 只需要 `contents: read`，不发布、不创建或覆盖 tag；
  分支 ref 上即使 `publish=true` 也不会发布。
- 发布 job 的 `contents: write` 只在 ref 为 `v*` tag 时授予。发布走 draft 流程：
  先 `gh release create --draft --verify-tag`（不挂资产）→ 上传四个资产 →
  `gh release edit --draft=false` 公开。任一步失败时 Release 保持 draft，不公开；
  同名 Release（含 draft）已存在时失败退出，不覆盖。重跑前需人工删除残留 draft
  （必要时删 tag 后重打）再重跑。构建/测试失败会在打包和发布前终止。

## 运行平台与依赖

- Release 资产为 `linux/amd64` 动态链接 ELF，构建于 `ubuntu-24.04`（glibc 2.39）；
  运行需 glibc >= 2.39 与 `libsqlite3-0`（publish job 会安装该库以执行校验）。

## SPK-01：Zeek 自定义 log writer（真实 Zeek → connector → mock Kafka）

- `docker/zeek-ndpi` 镜像内新增 Zeek 9.0.2 `WriterBackend` 插件
  `PROBE::UDSWriter`（脚本名 `PROBE_UDS`），将 `conn/http/dns/ssl/files` 以单条 JSON
  帧写入 `probe-connector` 的 Unix domain socket；`notice` 不进入 writer，保持默认
  `notice.log`。`zeek -N` 同时列出 `NDPI::Zeek` 与 `PROBE::UDSWriter`，nDPI 插件与
  `main.zeek` 行为、M1 回归不变。
- 写路径不落盘、不阻塞 Zeek logging 线程：每 stream 有界队列（默认 8192 条 /
  16 MiB，满则丢新并审计）+ 独立 sender/reader 线程；connect 有界非阻塞，发送
  `EAGAIN`/慢 reader 不反压 capture。
- 协议：请求 1 MiB / 响应 8 KiB body 上限、`seq` 每连接单调且重连重置、`epoch`
  校验；`ACK` 可累积；`BACKPRESSURE` 同 seq 退避重试，若其后已有新帧则重连重排；
  `KAFKA_UNAVAILABLE` → 停止写入（C，不缓存、逐条丢新并审计），
  `CONNECTOR_STOPPING` → 按 connector 不可用（B，有界队列 + 重连）；
  `INTERNAL`/`PROTOCOL`/半帧 → 关闭并按序重发未 ACK 帧。
- **投递语义为 at-least-once**：重连/重试会重发未 ACK 的 payload；connector 对
  每帧生成新的 `event_id`，writer 没有稳定 record_id，因此 Kafka 中可能出现同一
  payload 的多条 envelope，`probe_id:event_id` 只能去掉同一 envelope 的重复投递，
  不能去跨连接重复。下游需接受重复或用报文级键去重（稳定 record_id 列为后续工作）。
- `max_inflight_bytes` 下限为一条最大请求 body（1 MiB），低于该值配置报错；单条
  超过 inflight 字节窗口的记录由 sender 直接丢弃并审计（`frame_too_large`），
  不会 requeue 死循环。
- **本轮不实现磁盘缓存（SPK-04 推迟）**：B/C 期间只保留有界内存队列，超出或停机
  即丢弃并审计，记录**会丢**；C 的恢复只依赖 SPK-04 状态文件重新变为 `A`。
- CI：`zeek-writer.yml`（push/PR，阻塞 job）构建镜像并以非 root `zeek -N` 验证双
  插件、重跑 M1 nDPI 回归；真实 Zeek 9.0.2 读 pcap + 真实 `probe-connector`（mock
  Kafka）端到端校验 conn/http/dns（有则 ssl/files）、两个 topic、envelope、
  `observed_at` 对齐 Zeek `ts`、`community_id`、nDPI 五个原始字段（当前在
  `raw`，同时接受未来 `payload.unmapped`）、routed stream 无 ASCII 数据行、
  `notice` 不外发、connector 重启重连、mock probe 切 C 停写与恢复；e2e 只断言
  投递、顺序与 payload，不断言 `event_id` 唯一或去重。另有 writer 核心单元/组件
  测试（含 ASan/UBSan；覆盖 ACK 丢失重发、超限帧 drop、请求半帧计数、
  状态文件 `stat()` 挂死不阻塞入队）。


## 明确未验证（不得当作已通过）

- **probe 分发链路中的真实 zeek 消费未验证**：CI 的 netns 用例只验证对端建入容器
  netns、MTU/up 与 `rx_packets` 收到转发帧，不证明真实 zeek 进程正确解析 probe 转发
  的流量；SPK-01 的 writer e2e 验证的是 Zeek 读仓库 pcap → connector 路径，两者不同。
- **connector 真实 Kafka/SASL_SSL/TLS、真实 SIGKILL 与 UDS 慢读者/队列满端到端压测
  未验证**：v1 只验收 mock Kafka（issue #70）；BACKPRESSURE 仅由单元/组件测试覆盖。
- **SPK-01 磁盘缓存未实现（SPK-04 推迟）**：writer 在 connector 不可用（B）和 Kafka
  不可达（C）期间只有有界内存队列，溢出/停机/进入 C 即丢弃并审计，**记录会丢**；
  未做长时间队列打满、真实 SIGKILL/断电、宿主/SELinux UDS 权限与 live netns 联调。
- **SPK-01 未验证 nDPI 之外的新协议流**：e2e 使用仓库内 M1 pcap 与回环 timer 流覆盖
  conn/http/dns（视 pcap 内容含 ssl/files）；真实业务流量下的多 stream 并发/长期
  稳定性未压测。C 恢复依赖 SPK-04 状态文件，文件缺失时 writer 保持 C 到 Zeek 重启。
- 高 PPS 性能、IPv6 规则未验证；HTTPS 不在 v1 范围。
- 验收标准第 4、5 条仅由 dispatch 单元测试覆盖，不声称真实链路已验证。

## 部署前提

- 需要 `CAP_NET_RAW`（收包/注入）与 `CAP_NET_ADMIN`（建 veth、设置 MTU/up）；netns
  直挂模式还需要把对端建入目标 netns 的权限。
- `iproute2` 必须在 PATH；程序启动时探测 `ip -V`。PID 形式的 netns 目标还要求
  `nsenter` 可用；缺失时该路报 `unsupported` 并给出明确日志，进程不退出。
- `netns_pidfile` 必须是绝对路径，内容为单个正整数 PID；容器运行时需在重启后更新该
  文件（例如由 `docker inspect -f '{{.State.Pid}}'` 写入）。
- 默认宿主 netns 模式下，**引擎侧必须执行 `ip link set <peer> up` 并将 MTU 设为不小于
  本端**；否则该路长期 `kPeerWaitUp` 并按 FR-4 丢弃流量。netns 直挂模式由程序接管。
- API 只监听 `127.0.0.1`。默认无鉴权（兼容旧部署）；设置 `api.token` 或
  `PROBE_API_TOKEN` 后启用 Bearer 鉴权，管理后台需在请求头注入同一 token。
- SQLite 默认 `/xbits/data/filters.db`。

## 校验

- 本 tag 的 Actions run 中 `Build` 与 `Unit tests` 均通过（含 `connector_*`）；资产附 SHA-256。
- `probe --version`、`probe-connector --version` 与 `/api/v1/health.version` 由构建注入：
  tag 构建等于 tag（如 `v1.1.2`），普通 push/本地构建回退为 `0.0.0-dev+<12 位 short sha>`。
  release run 会校验两个 CLI 的 `--version`、真实启动实例校验 health 版本与 tag 一致；
  发布 job 下载 artifact 后再次校验两个二进制的 `--version` 与校验和。
- 当前 v1 二进制的 `--version` 报告 `contract-v1.5.0`；本文历史段落中的
  `contract-v1.4.0` 仅指当时版本，不是当前二进制的报告值。
- 程序只做链路层检测，不得把“链路 up”当成“引擎正常”。
