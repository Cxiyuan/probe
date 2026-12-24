# probe-ui 任务清单

状态图例：`[x]` 已完成并进仓 / `[ ]` 待做 / `[~]` 需外部配合（probe 侧或 root helper）。

纪律：本地只写代码；构建、测试、镜像产出全部由 GitHub Actions 执行
（`gh run list` / `gh run view --log-failed` 只读查看）。本地不执行
`pip install`、`pytest`、`ruff`、`mypy`、`python -m manger`。

## T.0 决策记录

- [x] T-00 后端语言定为 Python（owner 决定），落 `src/manger`，不新增仓库。
- [x] T-01 架构定为独立非 root BFF + 反向调用 probe `127.0.0.1:8787`；
      不把 UI 后端做进 probe 的 `api` 模块，避免与 nDPI M1–M4 耦合。
- [x] T-02 P0 零 probe 改动；probe 侧最小改动排到 P1。
- [x] T-03 规则写只走 probe HTTP API，BFF 不碰 `/xbits/data/filters.db`。
- [x] T-04 特权动作（配置应用/重启/升级）留给 P1 的 root helper，BFF 不持 root。

## T.1 P0 骨架（本期）

- [x] T-10 `src/manger` 目录骨架、`pyproject.toml`、`requirements*.txt`。
- [x] T-11 `settings.py`：环境变量解析 + 回环校验 + `--check` 可用的纯校验路径。
- [x] T-12 `errors.py`：统一错误封套 `{"error":{"code","message"}}`。
- [x] T-13 `security.py`：scrypt 口令哈希（stdlib）、token、登录失败滑窗限速。
- [x] T-14 `store.py`：会话表、meta 表、`stats_samples`（P0 建表不写）。
- [x] T-15 `probe_client.py`：白名单调用 + 超时/不可达映射（504/502）。
- [x] T-16 `sampler.py`：5s 采样环形缓冲 + 历史窗口查询。
- [x] T-17 `journal.py`：`journalctl --output=json` 读取、级别过滤、不可用降级。
- [x] T-18 `sysinfo.py`：`systemctl show` 与 `/proc/<pid>/stat` 只读解析。
- [x] T-19 `app.py`：lifespan、Host 头中间件、异常处理器、路由挂载。
- [x] T-1A 路由：auth / overview / rules / logs / system / healthz。
- [x] T-1B `__main__.py`：`--check` 与 uvicorn 启动。
- [x] T-1C 测试套件（auth / rules / overview / logs / system / sampler / settings / contract）。
- [x] T-1D `.github/workflows/manger.yml`：ruff + mypy + compileall + `--check` 冒烟 + pytest 覆盖率 + 特权调用扫描 + 路径卫生。
- [x] T-1E `deploy/probe-ui.service` 与 `deploy/env.example`。
- [x] T-1F `manger` workflow 全绿：93 个测试、总覆盖率 87.67%、ruff/mypy/冒烟全过
      （run 51591051323，2026-12-24）。首个红→绿循环修了 6 处：特权扫描误报、
      stdlib 类型下标化、B009/UP041、forward 返回类型、**POST /rules 漏 CSRF**、
      限速口径与空桶回收。
- [x] T-1G 打开 PR #55，`ci`（C++）与 `manger` 两个 workflow 全绿。
- [x] T-1H 设置闭环后端：`GET /settings`（只读参数 + 能力矩阵）、
      `POST /settings/password`（改口令 + 全量吊销旧会话）。

## T.2 P0 加固（接口不变，只补内部质量）

- [ ] T-20 会话存储改为 `sqlite3` 单连接 + 后台清理协程（现为每请求短连接）。
- [ ] T-21 `GET /logs` 增加 `q` 关键字过滤（PCRE 关闭，纯子串匹配）。
- [ ] T-22 `GET /overview` 增加 `since_ms` 增量参数，减少 UI 全量轮询。
- [ ] T-23 采样样本落 `stats_samples` 并提供 24h 保留（F-25 提前做，无需 probe 改动）。
- [ ] T-24 登录失败记录的按 IP 分桶持久化（重启不清零）。
- [ ] T-25 为 `ProbeClient` 增加连接池上限与并发上限（避免 UI 刷爆 probe 单线程）。
- [ ] T-26 覆盖率提到 80%，补 `probe_client` 超时/坏 JSON 分支用例。

## T.3 P1（需 probe 或 root helper 配合）

> 归属声明（2026-12-24 由「探针开发」会话确认）：T-30..T-33 是 **probe 数据面的 C++ 改动**，
> 由「探针开发」会话实现；本分支（Python BFF）只在这些端点就绪后调用，
> 不改 `src/framework`、`src/modules`。
>
> 已确认的排期：1) `config/effective` 与 2) `--check-config` 插在 M1–M2 之间；
> 3) `engines/zeek/check` 跟 M3 前后；4) 本地 Bearer token 独立、随时可插。当前 M1 不做。

- [~] T-30 probe 新增 `GET /api/v1/config/effective`（脱敏）——C++，探针开发会话。
- [~] T-31 probe 新增 `probe --check-config <path>`（只解析校验，不建目录不建库）——C++，探针开发会话。
- [~] T-32 probe 新增 `POST /api/v1/engines/zeek/check`（`dispatch_->check_once()`）——C++，探针开发会话。
- [~] T-33 probe 本地 API 加 Bearer token 鉴权——C++，探针开发会话；BFF 侧只加 header 注入。
- [ ] T-34 root helper 骨架：`/run/probe-helper.sock`、`root:probe-ui 0660`、`SO_PEERCRED` 校验、固定动作白名单。
- [ ] T-35 BFF `GET /config`（读 helper/probe 的有效配置）。
- [ ] T-36 BFF `PUT /config/draft` + `POST /config/validate`（调 probe `--check-config`）。
- [ ] T-37 BFF `POST /config/apply` + `GET /config/revisions` + `POST /config/revisions/{rev}/rollback`。
- [ ] T-38 BFF `POST /system/restart`（经 helper）。
- [ ] T-39 BFF `POST /engines/zeek/check` 透传给 probe。
- [ ] T-3A BFF `GET /logs/stream`（SSE，journald `--follow`）。
- [ ] T-3B 配置草稿的前置校验必须来自 probe，不在 BFF 复刻 schema（防漂移）。

## T.6 探针侧状态（外部依赖，不在本分支实现）

- [x] M1（Zeek 内 nDPI 集成）已完成并合并：PR #54 → merge `abccd0d`；
      `conn.log` 输出 `ndpi_master/app/category/confidence/guessed` 五列，
      TLS 1.2/1.3、HTTP、DNS 的 pcap 回归通过。合并前后 CI 全绿。
- [ ] nDPI 插件状态（是否加载、nDPI API 版本、插件健康）由 probe 在 **M2/M3**
      并入 `/api/v1/health` 或 `/api/v1/engines`；届时 BFF 直接在概览/引擎页展示，
      无需新增 BFF 端点。
- [ ] 真实 zeek 消费链路的端到端验证（probe 侧 M3 计划内）。

## T.4 P2

- [ ] T-40 限时/限额 pcap 诊断会话（先由 probe 实现，BFF 只暴露状态与下载）。
- [ ] T-41 版本清单与升级（helper 固定白名单 + 校验和）。
- [ ] T-42 单规则命中统计（先由 probe 加计数）。
- [ ] T-43 审计日志表与查询端点。
- [ ] T-44 多管理员与角色（单管理员够用时不做）。

## T.5 前端协作交付物

- [x] T-53 五个闭环的契约就绪（owner 定稿）：登录 → 概览 → 规则 → 日志 → 设置。
      设置页只用 `GET /settings` 渲染，能力未开放项必须显示 `requires` 而不是灰按钮。

- [ ] T-50 `GET /api/ui/v1/openapi.json` 作为前端唯一契约来源（已就绪，随代码演进）。
- [ ] T-51 错误码表：`unauthenticated`、`csrf_invalid`、`too_many_attempts`、
      `weak_password`、`invalid_password`、`bootstrap_invalid`、`already_initialized`、`not_initialized`、`probe_unreachable`、
      `probe_timeout`、`invalid_window`、`invalid_limit`、`invalid_since`、`invalid_import`、
      `logs_unavailable`、`host_not_allowed`、`not_found`、`invalid_argument`（已随代码冻结，新增需走本节）。
- [ ] T-52 离线态约定：`overview.probe.available=false` 时 UI 保留上次成功数据并打标记。

## 依赖图（P0）

```text
settings ─┬─ errors ── security ── store ──┬─ app ── routes ── main
          │                                │
probe_client ── sampler ────────────────────┤
journal ── sysinfo ─────────────────────────┘
```
