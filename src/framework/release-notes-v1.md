# 统一抓包入口 v1

本 Release 由 tag 触发的 CI 在 `linux/amd64` 上构建并运行 ctest 后生成；资产为
`probe` 与 `probe.sha256`。下载后需 `chmod +x probe`。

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
    配置新增 `spool.*`（enabled/path/max_bytes/segment_bytes/segment_interval_ms/
    retention_ms/min_free_bytes/queue_capacity/queue_bytes/recovery_interval_ms），
    默认配置文件与 runtime-verification 全量默认 JSON 同步。
- CI：编译、cppcheck、ctest、gitleaks、actionlint/yamllint、独立非阻塞 veth 探测；
  runtime-verification 覆盖真实 veth 建链、EMSGSIZE、MTU 恢复、netns 直挂与容器重启自愈。

## 明确未验证（不得当作已通过）

- **真实 zeek 消费未验证**：CI 的 netns 用例只验证对端建入容器 netns、MTU/up 与
  `rx_packets` 收到转发帧，不证明真实 zeek 进程正确解析流量。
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

- 本 tag 的 Actions run 中 `Build` 与 `Unit tests` 均通过；资产附 SHA-256。
- `--version` 与 `/api/v1/health.version` 由构建注入：tag 构建等于 tag（如 `v1.1.2`），
  普通 push/本地构建回退为 `0.0.0-dev+<12 位 short sha>`；release job 会真实启动实例校验 health 版本与 tag 一致。
- 程序只做链路层检测，不得把“链路 up”当成“引擎正常”。
