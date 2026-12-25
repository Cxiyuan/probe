# probe-helper 设计（T-34）

> 状态：W3 骨架已交付；`config.validate` / `ping` / `system.restart_probe`（默认关闭）可用，
> `config.apply` 本期**固定返回 `unsupported`（501）**，原子替换 + 备份 + revision 的协议在
> 本文 §7 写死，由 T-37 按此实现。
>
> 归属：`src/helper/**` 只有本会话维护；BFF（`src/manger`）侧调用在 T-35..T-38 接入。

## 1. 为什么需要它

`probe-ui.service`（BFF）以 `probe-ui` 普通用户运行，`ProtectSystem=strict`、只写
`/var/lib/probe-ui`。而配置应用、`systemctl restart probe.service` 必须以 root 执行。
把 BFF 抬成 root 会把整个 HTTP 攻击面变成 root 攻击面，直接违反 C-1。

因此引入**独立进程** `probe-helper`：

- 唯一以 root 运行的组件，代码面只有一个 socket server + 4 个固定动作；
- 不做 HTTP、不做认证、不做业务；BFF 仍然是唯一对外的管理入口；
- 与 BFF 之间只通过 `/run/probe-helper.sock` 通信，内核用 `SO_PEERCRED` 判定身份。

非目标（本文件明确排除，后续也不要长出来）：

- 不提供 shell、不提供任意命令/参数、不提供任意路径读写、不监听 TCP 端口；
- 不做配置 schema 复刻（校验一律委托 `probe --check-config`，防漂移）；
- 不存会话、不存规则真身、不存配置正文（C-4）；
- 不实现 BFF 侧调用（T-35..T-38）。

## 2. 传输与帧

| 项 | 值 |
| --- | --- |
| 地址 | `/run/probe-helper.sock`（`HELPER_SOCKET_PATH` 可覆盖，必须是绝对路径） |
| 类型 | `AF_UNIX` / `SOCK_STREAM`，不监听任何 `AF_INET*` |
| 目录 | 0755（默认 `/run`；`RuntimeDirectory=probe-helper` 另外提供 0755 私有目录） |
| socket 文件 | `0660 root:probe-ui`，由进程 `bind` 后立即 `chmod` + `chown` |
| 帧 | 单请求单响应，JSON 一行，`\n` 结尾，UTF-8 |
| 帧上限 | 64 KiB（`HELPER_MAX_FRAME_BYTES`，允许 1 KiB..1 MiB） |
| 连接语义 | 一个连接一个请求；响应写完即关（不给流水线/长连接留状态） |
| 读超时 | 5s（`HELPER_REQUEST_TIMEOUT_S`）：指“从 accept 到读完整帧” |
| 动作硬上限 | 10s（`HELPER_SUBPROCESS_TIMEOUT_S`）：子进程总时长 |

> 5s 是对端的**读帧**预算，动作本身最多 10s；BFF 侧客户端超时应取 15s
> （T-35 实现时按此设置），否则冷启动的 `--check-config` 会被客户端先掐断。

请求：

```json
{"id":"9f1c4a2e","action":"config.validate","params":{"path":"/xbits/etc/probe.json"}}
```

响应：

```json
{"id":"9f1c4a2e","ok":true,"result":{"path":"/xbits/etc/probe.json","exit_code":0,"valid":true,"stderr_tail":""},"error":null}
```

失败：

```json
{"id":"9f1c4a2e","ok":false,"result":null,"error":{"code":"unknown_action","message":"unknown action 'config.write'"}}
```

不变量（`probe_helper/protocol.py` 强制）：

- `id`：字符串，1..128 字符，不可有前后空白、不可含控制字符；服务端原样回传。
- `action`：`[a-z][a-z0-9_.]*`，长度 ≤ 64；**不允许通配、不允许把参数塞进动作名**。
- `params`：JSON 对象，缺省 `{}`；动作层再校验键集合，多一个键就 400。
- 顶层出现未知字段 → `invalid_request`：宁可拒绝，也不要“客户端以为生效了”。
- `ok=true` ⟺ `error=null`；`ok=false` ⟺ `result=null`。
- 错误体只有 `{code,message}`，**不回显**请求原文/配置正文/token。
- 响应编码后超过帧上限 → 退化为 `response_too_large` 错误信封。

错误码（稳定契约，BFF 按 `code` 分支）：

| code | status | 触发 |
| --- | --- | --- |
| `bad_json` | 400 | 帧不是合法 UTF-8 / JSON |
| `frame_too_large` | 413 | 超过 64 KiB |
| `invalid_request` | 400 | 顶层字段/`id`/`action` 形态错误、帧未以 `\n` 结束 |
| `unknown_action` | 404 | 不在白名单 |
| `invalid_params` | 400 | 参数缺失/多余/类型错 |
| `path_not_allowed` | 400 | 路径越界、`..`、非 `.json`、不存在、非普通文件 |
| `peer_not_allowed` | 403 | `SO_PEERCRED` 判定失败 |
| `request_timeout` | 408 | 读帧超时 |
| `unsupported` | 501 | 动作存在但本期未实现 / 开关关闭 |
| `upstream_failed` | 502 | 子进程非预期退出码、无法执行 |
| `upstream_timeout` | 504 | 子进程超时 |
| `internal_error` | 500 | 未预期异常 |
| `response_too_large` | 500 | 响应超过帧上限 |

## 3. 鉴权（`SO_PEERCRED`）

客户端不提供任何身份字段；内核在 `connect()` 时记录对端凭据，服务端
`getsockopt(SOL_SOCKET, SO_PEERCRED)` 读到 `struct ucred {pid,uid,gid}`：

- 放行条件：`uid == HELPER_ALLOWED_UID`（默认解析 `probe-ui`）
  **或** `gid == HELPER_ALLOWED_GID`（默认 `probe-ui` 组）；
- `uid == 0` 额外放行（`HELPER_ALLOW_ROOT=1`，默认开启）：root 本来可以无视
  文件权限直接写 `/xbits`，拦 socket 只是安全剧场；保留它是为了排障方便；
- 其它对端：**在读取请求之前**返回 `403 peer_not_allowed` 并关闭连接，
  不消耗解析/子进程预算；
- `getsockopt` 失败按拒绝处理（fail closed）。

文件权限与凭据校验是两道独立闸门：`0660 root:probe-ui` 挡住无关用户，
`SO_PEERCRED` 挡住“同组但不是 probe-ui”的情况（例如被误加进组的进程），
也挡住 socket 被误 `chmod 0666` 时的横向访问。

## 4. 动作白名单 v1

白名单只有这 4 个名字，登记在 `probe_helper/actions.py::SPECS`；未知动作 404，
不做前缀/正则匹配，不接受“动作名 + 参数内联”。

| 动作 | 参数 | 本期行为 | 语义 |
| --- | --- | --- | --- |
| `ping` | `{}` | **已实现** | `{"pong":true,"service":"probe-helper","version":"0.1.0"}` |
| `config.validate` | `{"path": "/xbits/etc/*.json"}` | **已实现** | `probe --check-config <realpath>` → `{path,exit_code,valid,stderr_tail}` |
| `config.apply` | `{"path": "/xbits/etc/probe.json"}` | **未实现 → 501 `unsupported`** | 见 §7，T-37 接入 |
| `system.restart_probe` | `{}` | **已实现但默认关闭**（`HELPER_ALLOW_RESTART=0` → 501 `unsupported`；`=1` → `systemctl restart probe.service`） | `{unit,exit_code,stderr_tail}` |

补充约定：

- `config.validate` 的 `exit_code` 原样回传 `0`（通过）/ `2`（配置非法），两者都算
  “调用成功”，由 BFF 决定 200 还是 422；其余退出码视为 helper 或 probe 异常 →
  `upstream_failed`（502）。`stderr_tail` 截取尾部 4096 字符，`stderr` 里的
  配置正文由 probe 自己控制（`--check-config` 只输出错误定位）。
- `system.restart_probe` 的 argv 是常量 `["/usr/bin/systemctl","restart","probe.service"]`，
  unit 名不可由参数覆盖；重启开关关闭时**完全没有子进程**产生。
- `ping` 不触发任何子进程，可用于 BFF 启动时的自检（T-38 之后接入）。
- 每个动作的参数集合是封闭的：`frozenset` 比对缺失/多余键，错误信息只列键名。

## 5. 路径校验（`config.*`）

请求里的 `path` 依次过这些检查（`validate_config_path`），任一失败 → `path_not_allowed`：

1. 必须是字符串、非空、≤ 4096 字符，不含 `\x00`、换行、制表符；
2. 必须绝对路径（`/` 开头）；
3. 按 `PurePosixPath(raw).parts` 检查，含 `..` 段直接拒绝（不做 “归一化后再放行”，
   避免“看起来合法”的写法掩盖越界意图）；
4. 字面量必须以 `.json` 结尾；
5. `realpath(path)` 必须以 `realpath("/xbits/etc")` 为前缀（`commonpath` 语义，
   不是字符串 `startswith` 的近似判断）；等于目录本身也拒绝；
6. `realpath` 结果同样必须以 `.json` 结尾（防止 `.json` 符号链接指向 `/etc/shadow`）；
7. 目标必须是**已存在的普通文件**（`S_ISREG`），目录/FIFO/设备一律拒绝。

因此：

- `/xbits/etc/probe.json` ✅
- `/xbits/etc/../etc/passwd` ❌（`..`）
- `/xbits/etc/link.json -> /etc/shadow` ❌（realpath 越界且非 `.json`）
- `/tmp/probe.json` ❌（不在白名单目录）
- `/xbits/etc/probe.conf` ❌（后缀）
- `/xbits/etc` ❌（不是文件）

`/xbits/etc` 是**协议常量**，不接受环境变量覆盖；`Settings.validate()` 即使收到
其它值也会拒绝启动。

## 6. 子进程纪律

```python
subprocess.run(argv_list, capture_output=True, timeout=10, check=False, env=allowlisted_env)
```

- 只用 list argv，**禁止** `shell=True`、禁止 `str` 命令、禁止字符串拼接；
- argv 元素来自常量 + 已校验的 `realpath`，不接受用户提供的可执行文件或 flag；
- 环境变量白名单：`PATH` 固定，只透传 `PROBE_API_TOKEN`（probe 的
  `--check-config` 支持该 env 覆盖）；`systemctl` 只透传 `SYSTEMD_LOG_LEVEL`/`LANG`；
- 输出只回尾部 4096 字符，避免把整份 stderr 塞进 64 KiB 帧；
- 超时 → `upstream_timeout`（504）；`FileNotFoundError`/`OSError` → `upstream_failed`。
- `argument injection` 风险面：`path` 已 realpath 且以 `/` 开头，不会被当成 flag；
  动作参数集合封闭，也不存在“额外 flag”通道。

日志（stderr → journald）只写：动作名、请求 `id`、对端 uid、错误码、退出码、
stderr 尾部（截断）。**不写**配置正文、不写 `PROBE_API_TOKEN`、不写请求原文。

## 7. `config.apply` 协议（本期不实现，T-37 按此实现）

本期返回 `501 unsupported`。T-37 落地时必须满足以下协议，不接受简化版：

1. 入参：`{"path": "/xbits/etc/probe.json", "expected_revision": "<sha256>"}`。
   `expected_revision` 可选；提供时用于乐观并发（与当前 `current_revision` 不符 →
   `409 revision_conflict`）。
2. 目标路径必须等于 `realpath("/xbits/etc/probe.json")`——`config.apply` **只允许
   probe 主配置**，不接受任意 `.json`（`config.validate` 才允许目录内任意文件）。
3. 写入序列（全程在 helper 内，无 shell）：
   1. 取 `/run/probe-helper/apply.lock` 的 `flock`（同时只允许一个 apply）；
   2. 读取目标现状 → 计算 `current_revision = sha256(内容)`；
   3. 写临时文件 `<dir>/.probe.json.tmp-<pid>-<rand>`（`0600`、`O_NOFOLLOW`、
      `O_EXCL`），`fsync(fd)`；
   4. 对临时文件跑 `probe --check-config <tmp>`，`exit_code != 0` → 删除临时文件并回
      `422 config_invalid` + `stderr_tail`（**绝不**把非法配置落到正式路径）；
   5. 备份：`/xbits/etc/.revisions/<revision>/probe.json`（或
      `<ts>-<revision>.json`），备份本身 `0600 root:root`，缺失时先用现有内容补齐；
   6. `os.replace(tmp, target)` 完成原子替换，随后 `fsync(目录 fd)`；
   7. `chmod 0640` + `chown 0:<probe 组>`（保持 probe 可读）；
   8. 可选 `restart` 子步骤：仅当 `HELPER_ALLOW_RESTART=1` 且入参
      `restart: true` 时执行 §4 的固定 restart；否则由 probe 自身 reload。
4. 响应：`{"path","revision","previous_revision","backup","restarted"}`。
5. 失败必须让磁盘保持“要么旧内容、要么新内容”：任何一步失败都回滚（删除 tmp，
   目标不变），并把错误码回给 BFF。
6. `revision` 定义：配置文件的 `sha256` 十六进制小写（不含时间戳），这样同样内容
   得到同样 revision，rollback 可以按内容寻址。`GET /config/revisions` 列出
   `.revisions/` 下的条目，`POST /config/revisions/{rev}/rollback` 复用同一套
   3-8 步（把备份内容当作新内容 apply 一次，产生新的 revision 记录）。
7. 审计：每次 apply/rollback 追加一行 JSON 到 journald（动作、对端 uid/pid、
   旧/新 revision、结果），不落单独审计文件（F-33 再决定是否落盘）。

## 8. `--check` 契约

`probe-helper --check`（以及 `python -m probe_helper --check`）：

- 校验 socket 路径（绝对、≤100 字节、父目录存在）、uid/gid 可解析、
  `probe` 二进制存在且可执行、`HELPER_ALLOW_RESTART` 合法（开启时还要求
  `/usr/bin/systemctl` 可执行）、帧上限/超时范围、日志级别；
- 通过 → 退出 0 并在 stdout 打印配置摘要 JSON（`status/service/version/socket/
  peer/probe/limits/actions/unsupported_actions/restart_enabled`），
  **不创建 socket、不建目录、不调用 probe**；
- 失败 → stderr 一行 `error: ...`，退出 2（与 BFF 的 `manger --check` 对齐）。

## 9. 部署

```text
/opt/probe-helper/                 # 只读（ReadOnlyPaths）
├─ DESIGN.md
├─ deploy/probe-helper.service
└─ venv/                           # 只装标准库包，无第三方运行时依赖
/etc/probe-helper/env              # EnvironmentFile=-，仅 root 可读
/run/probe-helper.sock             # 0660 root:probe-ui
/run/probe-helper/                 # RuntimeDirectory，0755，暂存/锁
/xbits/etc/probe.json              # 唯一可写落点（T-37 起）
```

安装顺序：`probe.service` → `probe-helper.service` → `probe-ui.service`
（unit 里 `After=probe.service`、`Before=probe-ui.service`）。

部署参数全部走 `/etc/probe-helper/env`（`EnvironmentFile`），默认值如下：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `HELPER_SOCKET_PATH` | `/run/probe-helper.sock` | 必须是绝对路径，≤100 字节 |
| `HELPER_ALLOWED_UID` | `probe-ui` | 用户名或数字 uid |
| `HELPER_ALLOWED_GID` | `probe-ui` | 组名或数字 gid |
| `HELPER_ALLOW_ROOT` | `1` | root 自身是否放行 |
| `HELPER_PROBE_BIN` | `/usr/local/bin/probe` | probe 二进制绝对路径；装在别处必须覆盖 |
| `HELPER_ALLOW_RESTART` | `0` | 是否开放 `system.restart_probe` |
| `HELPER_MAX_FRAME_BYTES` | `65536` | 帧上限，允许 1 KiB..1 MiB |
| `HELPER_REQUEST_TIMEOUT_S` | `5` | 读帧超时 |
| `HELPER_SUBPROCESS_TIMEOUT_S` | `10` | 子进程硬上限 |
| `HELPER_LOG_LEVEL` | `INFO` | DEBUG/INFO/WARNING/ERROR/CRITICAL |

`HELPER_SOCKET_PATH`、`HELPER_ALLOWED_*`、`HELPER_ALLOW_RESTART` 的取值限制写在
`settings.py::Settings.validate()`；`--check` 与启动共用同一套校验。

systemd 加固与理由：

| 指令 | 理由 |
| --- | --- |
| `User=root` | 唯一需要特权的动作（写 `/xbits/etc`、`systemctl restart`） |
| `ProtectSystem=strict` + `ReadWritePaths=/xbits/etc /run` | 除配置与 socket 外全只读；`/etc`、`/usr` 不可写 |
| `ProtectHome=yes` / `PrivateTmp=yes` | 不碰用户目录，tmp 私有 |
| `ReadOnlyPaths=/opt/probe-helper` | 代码目录不可被自己改写 |
| `RestrictAddressFamilies=AF_UNIX` | 不监听、不外连；`systemctl` 也只走 UNIX socket |
| `CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER` | chown socket + 写配置够用；`systemctl` 以 uid 0 走 systemd 的 UNIX socket，不需要额外 capability |
| `SystemCallFilter=@system-service` | 屏蔽 mount/ptrace 等无关系统调用（`SystemCallErrorNumber=EPERM`） |
| `NoNewPrivileges=yes` / `RestrictSUIDSGID=yes` | 不产生新的提权面 |
| `UMask=0077` | 新建文件默认 0600，显式 chmod 才放宽 |

> `SystemCallFilter` 与 capability 限制在真机上必须用 T-38 的重启路径验收一次；
> 若 `systemctl` 因 seccomp/权限失败，先放宽 `SystemCallFilter`，不要放弃加固项。

## 10. 威胁模型

| 威胁 | 处置 |
| --- | --- |
| BFF 被拿下 | 攻击者最多能调用 4 个动作：validate 任意 `/xbits/etc/*.json`、apply（T-37 限定主配置 + 备份）、restart（默认关闭）、ping；无 shell、无任意路径读写 |
| 本机其它用户 | socket `0660 root:probe-ui` + `SO_PEERCRED` 双闸门；未授权直接 403 |
| 同组恶意进程伪装 BFF | 能调用白名单动作（设计上无法区分同 uid 的两个进程）；因此 T-37 的 apply 必须做备份 + revision，BFF 侧再加 CSRF/会话校验 |
| 路径穿越 / 符号链接 | realpath + 前缀比较 + `.json` 双重校验，`..` 直接拒绝 |
| 参数注入 | 动作参数封闭集合，argv 常量，无 shell |
| 大帧/慢连接 DoS | 64 KiB 上限、5s 读超时、单线程串行、accept backlog 16（本机场景足够） |
| 日志注入/泄密 | 不记录请求原文与配置正文；stderr 只留尾部并截断 |
| 重放 | 无状态、无副作用重放价值：validate/ping 幂等；restart/apply 由 BFF 会话 + CSRF 控制（T-37/T-38） |

## 11. 模块结构

```text
src/helper/
├─ pyproject.toml             # setuptools + ruff/mypy/pytest 配置（无运行时依赖）
├─ requirements-dev.txt
├─ DESIGN.md                  # 本文件
├─ probe_helper/
│  ├─ __init__.py             # 版本 / 服务名 / 协议标识
│  ├─ __main__.py             # serve / --check
│  ├─ settings.py             # env → Settings，validate()（--check 与启动共用）
│  ├─ protocol.py             # 帧编解码、64 KiB/超时、错误码与信封
│  ├─ peer.py                 # SO_PEERCRED 读取 + PeerPolicy（可注入）
│  ├─ actions.py              # 白名单 registry、路径校验、subprocess 封装
│  └─ server.py               # 单线程 selectors accept 循环、socket 权限
├─ tests/                     # 不需要 root：临时 socket、注入 peer、mock subprocess
└─ deploy/probe-helper.service
```

比 T-34 骨架多出的 `settings.py`：`--check` 与启动必须共用同一套解析/校验，
放进 `__main__` 会让它不可测、容易被复制成两份。其余文件与骨架一致。

## 12. 测试与 CI

`tests/`（不需要 root、不需要 probe、不建系统 socket）：

| 文件 | 覆盖 |
| --- | --- |
| `test_protocol.py` | 编解码、未知字段、坏 JSON、超长帧、`\n` 缺失、错误封套不变量、响应超限降级 |
| `test_peer.py` | uid/gid/root 允许与拒绝、`struct ucred` 布局、名字解析失败 |
| `test_paths.py` | 合法路径、`..`、符号链接越界、非 `.json`、目录外、目录本身、缺失文件 |
| `test_actions.py` | 白名单拒绝未知动作、参数缺失/多余、`config.apply` → 501、restart 开关、mock subprocess 断言 argv 与 env、退出码映射、超时映射、stderr 截断 |
| `test_server.py` | 真实临时 UNIX socket 端到端：ping、未知动作、坏帧、超大帧、peer 拒绝（注入 fake `SO_PEERCRED`）、socket 权限 0660、SIGTERM 式 shutdown |
| `test_check.py` | `--check` 合法 → 0 + JSON 摘要；非法 probe/uid/socket/开关 → 2；不创建 socket |

`.github/workflows/helper.yml`：path filter `src/helper/**`，ubuntu-24.04、Python 3.12，
守卫（tracked 文件后缀、无 `shell=True`/`setuid`、只许 `AF_UNIX`、unit 必须 `User=root`）
→ `ruff check .` → `mypy` → `compileall` → `--check` 冒烟 → 真实 socket ping 冒烟 →
`pytest --cov=probe_helper`（覆盖率门槛 85%）。CI 不执行需要 root 的集成测试
（真实 chown 到 `probe-ui`、真实 `systemctl restart` 由 T-38 在验收机执行）。
本机若是非 Linux，`SO_PEERCRED` 用例自动 skip——helper 只部署 Linux，CI 才是判据。

本期 helper workflow 实跑：127 个用例通过，覆盖率 92%（门槛 85%），
`--check` 冒烟与真实 socket ping 冒烟均通过；需要 root 的部分留给 T-38 验收机。

## 13. 交接（T-35..T-38）

- **T-35**：无 helper 依赖，已完成。
- **T-36**：BFF `POST /config/validate` 走 `config.validate`；客户端超时 ≥ 15s，
  把 `exit_code`/`valid`/`stderr_tail` 原样映射给前端（不要复刻 schema）。
- **T-37**：按 §7 实现 `config.apply` 及 revisions/rollback；在此之前 BFF 必须把
  `501 unsupported` 透传成明确的“未实现”，不要假装成功。
- **T-38**：`POST /system/restart` 走 `system.restart_probe`；部署时设
  `HELPER_ALLOW_RESTART=1` 并在真机验收 seccomp/capability 限制。
- 任何新增动作都必须先改 §4 表格 + `SPECS`，并补 `test_actions.py` 用例；
  不接受“临时多加一个 action”。
