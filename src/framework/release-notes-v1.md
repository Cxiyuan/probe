# 统一抓包入口 v1

本 Release 由 tag 触发的 CI 在 `linux/amd64` 上构建并运行 ctest 后生成；资产为
`probe-interface` 与 `probe-interface.sha256`。下载后需 `chmod +x probe-interface`。

## v1.0.1 运行时变化

- `libstdc++`、`libgcc`、`sqlite3` 已静态链入；**glibc 保持动态**（不做全静态）。
- 运行环境要求：`glibc ≥ 2.38`（Ubuntu 24.04+ / Debian 13+ / Anolis OS 23.5+ 等），
  不再依赖系统 `libstdc++` / `libsqlite3`。
- 发布 job 增加依赖自检：`ldd` 只允许 `libc.so.6`/`ld-linux`/`linux-vdso`，且不得残留
  `GLIBCXX_` 动态符号；不满足则失败、不发 Release。

## v1 交付内容

- C++17 / Linux AF_PACKET 抓包程序，三路 veth 分发（dpi / suricata / zeek）。
- 四元组热加载过滤：源 IP、目的 IP、目的端口、TCP/UDP 协议；支持 `any` 与 IPv4 CIDR；
  单规则四元素 AND、规则间 OR；空规则表默认放行（可配）。
- SQLite 持久化：启动加载、运行期新增/修改/删除同步写库；内存快照原子替换。
- veth ensure：程序成对创建，只配置本端 MTU/up；对端由引擎侧置 up 并保证 MTU。
- HTTP/JSON API（仅 `127.0.0.1`）：规则增删改查、veth 七态状态、实时流量统计。
- CI：编译、cppcheck、ctest、gitleaks、actionlint/yamllint、独立非阻塞 veth 探测。

## 明确未验证（不得当作已通过）

- **真实 veth + 真实引擎消费未验证**：`tests/integration/` 为空（A73 为后置项）；
  `e2e-veth-probe` 只证明 runner 能创建 veth 并置 up，不证明引擎在收包（A77）。
- 高 PPS 性能、IPv6 规则、HTTPS/鉴权均未验证或不在 v1 范围。
- 验收标准第 4、5 条仅由 dispatch 单元测试覆盖，不声称真实链路已验证。

## 部署前提

- 需要 `CAP_NET_RAW`（收包/注入）与 `CAP_NET_ADMIN`（建 veth、设置本端 MTU/up）。
- `iproute2` 必须在 PATH；程序启动时探测 `ip -V`。
- **引擎侧必须执行 `ip link set <peer> up` 并将 MTU 设为不小于本端**；否则该路长期
  `kPeerWaitUp` 并按 FR-4 丢弃流量——程序只检测、不代管对端。
- API 只监听 `127.0.0.1`，无鉴权；SQLite 默认 `data/filters.db`。

## 校验

- 本 tag 的 Actions run 中 `Build` 与 `Unit tests` 均通过；资产附 SHA-256。
- 程序只做链路层检测，不得把“链路 up”当成“引擎正常”。
