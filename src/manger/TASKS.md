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
- [x] T-05 会话库维持「每请求短连接 + WAL + busy_timeout」；不做长连接。单管理员本机
      UI 的并发量很小，短连接天然线程安全；维护改由后台协程每 60s 扫一次。
- [x] T-06 `GET /overview?since_ms=` 的语义：`since_ms` 传 UI 上次 `generated_at_ms`；
      若上次之后没有新采样且聚合缓存未超两个采样周期，直接回缓存（`cached=true`、不敲 probe）；
      否则重新采集。口径见 AC-54。
- [x] T-07 stats 采样落库保留期默认 86400s（`MANGER_SAMPLE_PERSIST_RETENTION_S`，上限 7d），
      内存环形缓冲仍按 `sample_retention_s` 保留 1h，历史查询窗口按落库保留期夹取。
- [x] T-08 `MANGER_TRUST_PROXY` 默认关闭；只有本机反向代理确实重写 `X-Forwarded-For` 时才打开，
      否则任何人可伪造来源 IP 绕过登录限速。
- [x] T-09 写请求统一要求 `application/json` 且 `Origin`（若存在）必须在回环白名单内；
      错误码新增 `unsupported_media_type`（415）与 `origin_not_allowed`（403）。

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

## T.2 P0 加固（本期已全部完成，接口只增不改）

- [x] T-20 后台维护协程（`manger.app.maintenance_loop`，60s 一次）：清理过期会话、
      超保留期采样、过期登录失败记录，并回收限速桶。会话连接模型保持短连接（T-05）。
- [x] T-21 `GET /logs?q=` 纯子串过滤（大小写不敏感，1..128 字符，不用 PCRE）。
      过滤在读取后做，所以 `limit` 是过滤前的抓取上限。
- [x] T-22 `GET /overview?since_ms=` 增量轮询：命中缓存时不调用 probe，返回 `cached=true`；
      负值 → `400 invalid_since`。
- [x] T-23 采样落 `stats_samples`（每 5s 一行 JSON），24h 保留；`GET /stats/history` 优先读库，
      库不可用/无数据回退内存，响应含 `source`（`sqlite` / `memory`）与 `retention_s`。
- [x] T-24 登录/改口令失败记录落 `login_failures`，重启后仍在滑窗内的失败继续生效；
      登录成功或改口令验证通过会同时清掉内存桶与库记录。
- [x] T-25 `ProbeClient` 并发上限（默认 4，`MANGER_PROBE_MAX_CONCURRENCY`）+ 响应体上限
      （`MANGER_MAX_UPSTREAM_BODY`，超出标记 `truncated`）；白名单改为逐条
      `(method, path)` 登记并拒绝 `..`、`//`、`?`、`#`、`%`。
- [x] T-26 覆盖率：新增 probe 客户端、持久化、维护、写请求门禁用例；
      146 个测试、总覆盖率 89.77%（门禁 65%），run 51606170874。

## T.3 P1（需 probe 或 root helper 配合）

> 归属声明（2026-12-24 由「探针开发」会话确认）：T-30..T-33 是 **probe 数据面的 C++ 改动**，
> 由「探针开发」会话实现；本分支（Python BFF）只在这些端点就绪后调用，
> 不改 `src/framework`、`src/modules`。
>
> 已确认的排期：1) `config/effective` 与 2) `--check-config` 插在 M1–M2 之间；
> 3) `engines/zeek/check` 跟 M3 前后；4) 本地 Bearer token 独立、随时可插。当前 M1 不做。

- [x] T-30 probe 新增 `GET /api/v1/config/effective`（脱敏）——探针开发会话，PR #58（19ac98f）已交付并经 QA 复核。
- [x] T-31 probe 新增 `probe --check-config <path>`——探针开发会话，PR #58。
- [x] T-32 probe 新增 `POST /api/v1/engines/zeek/check`——探针开发会话，PR #58。
- [x] T-33 probe 本地 API 加 Bearer token 鉴权——探针开发会话，PR #58；BFF 侧 `MANGER_PROBE_TOKEN`
      已对所有 probe 调用注入 `Authorization: Bearer`（`ProbeClient(token=...)`）。
- [x] T-34 root helper 骨架：`/run/probe-helper.sock`、`root:probe-ui 0660`、`SO_PEERCRED` 校验、固定动作白名单。
      `src/helper/`（PR #83）。本期只有 `ping`、`config.validate`、`system.restart_probe`
      （需 `HELPER_ALLOW_RESTART=1`，默认关闭）可用；`config.apply` 返回 `unsupported`（501），
      原子替换/备份/revision 协议见 `src/helper/DESIGN.md` §7，BFF 侧接入在 T-36..T-38。
- [x] T-35 BFF `GET /config`：只读透传 probe `config/effective`（写入/应用仍等 T-34）。
- [ ] T-36 BFF `PUT /config/draft` + `POST /config/validate`（调 probe `--check-config`）。
- [ ] T-37 BFF `POST /config/apply` + `GET /config/revisions` + `POST /config/revisions/{rev}/rollback`。
- [ ] T-38 BFF `POST /system/restart`（经 helper）。
- [x] T-39 BFF `POST /engines/zeek/check` 透传给 probe（CSRF 校验，同步返回 check_once 结果）。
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
- [x] T-51 错误码表：`unauthenticated`、`csrf_invalid`、`too_many_attempts`、
      `weak_password`、`invalid_password`、`bootstrap_invalid`、`already_initialized`、`not_initialized`、`probe_unreachable`、
      `probe_timeout`、`invalid_window`、`invalid_limit`、`invalid_since`、`invalid_import`、
      `logs_unavailable`、`host_not_allowed`、`origin_not_allowed`、`unsupported_media_type`、
      `not_found`、`method_not_allowed`、`http_error`、`invalid_argument`、`internal_error`（已随代码冻结，新增需走本节）。
      `invalid_since` 同时覆盖 `/logs?since=` 字符串与 `/overview?since_ms=` 整数。
- [x] T-52 离线态约定：`overview.probe.available=false` 时 UI 保留上次成功数据并打标记
      （见 FEATURES「UI 消费约定」）。

## T.7 前端实现（ui/，本期）

- [x] T-60 `ui/` 骨架：Vite + React + TS + Tailwind v4 + shadcn base/base-nova。
- [x] T-61 应用壳（Sidebar + 路由 + 鉴权守卫）、登录/首次初始化、概览（离线态 + 趋势）。
- [x] T-65 `.github/workflows/ui.yml`：lint / typecheck / vitest / build / artifact。
- [x] T-62 规则页：列表、创建/编辑、批量删除、导入导出。
- [x] T-63 日志页：level/since/q/limit 查询与降级。
- [x] T-64 设置页：只读参数、capabilities、改口令。
- [x] T-66 BFF 静态托管 `ui/dist`（`MANGER_UI_DIR` + SPA fallback）：`manger/static_ui.py`
      在现有路由之后挂载 GET/HEAD 的 SPA；自定义路径转换器把 `/api/**` 从静态路由正则里排除，
      所以未知 API 路径仍是 JSON 404、405 与尾部斜杠 307 语义不变。路径按段拒绝 `..`/`%2e`/NUL，
      `resolve()` 后必须仍在 `ui_dir` 后代（越界符号链接同样 404），目录不列清单；
      `index.html` 为 `no-cache`、`assets/*` 长缓存，静态响应不带 Cookie；目录缺失或无
      `index.html` 只告警降级，`--check` 回显 `ui_dir` 且不建目录。
      187 个测试、总覆盖率 90.26%（门禁 65%），ruff/mypy/compileall/`--check` 冒烟全过
      （run 51725046025，PR #81）。
- [x] T-67 OpenAPI 类型生成与漂移检查：`ui/scripts/sync-openapi.mjs` + `openapi-contract`
      job（临时起 BFF 重新生成 `src/api/schema.d.ts`，`git diff --exit-code`），PR #82。
- [x] T-68 Playwright 五闭环 e2e 与截图产物：6 条用例（chromium，MSW）+ 截图/report
      artifact；同 PR #82 增加 9 条 jsdom 组件测试。

纪律例外（owner 批准）：前端线本地允许 `npm install` 与 `npm run dev`
（可用 Orca 内置浏览器截图）；lint/typecheck/test/build 仍在 CI 执行。
详见 `src/manger/UI.md`。

## 依赖图（P0）

```text
settings ─┬─ errors ── security ── store ──┬─ app ── routes ── main
          │                                │
probe_client ── sampler ────────────────────┤
journal ── sysinfo ─────────────────────────┘
```
