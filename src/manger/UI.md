# probe-ui 前端（ui/）

与 BFF（`src/manger`）配套的本机管理 UI。仓库根目录 `ui/` 存放 Vite SPA；
BFF 提供 `/api/ui/v1/**`，并可在设置 `MANGER_UI_DIR` 后同端口托管 `ui/dist`
（生产默认做法，见下文「生产托管」）。

## 技术栈

- Vite + React + TypeScript，Tailwind CSS v4（`@tailwindcss/vite`，无 `tailwind.config`）
- shadcn/ui：`base`（Base UI）+ `base-nova` 预设，包管理器 npm
- 路由 `react-router`；数据 `@tanstack/react-query`；图标 `lucide-react`
- 开发期 mock：MSW（仅 `VITE_MOCK=1` 时启动，产物不含 mock 代码）

## 目录

```text
ui/
├─ components.json        # shadcn 配置（base/base-nova/别名）
├─ src/
│  ├─ api/                # fetch 封装、会话、概览类型
│  ├─ components/         # app shell、鉴权守卫、ui/*（shadcn 生成）
│  ├─ features/           # auth / overview / rules / logs / settings
│  ├─ dev/                # MSW mock（dev only）
│  └─ lib/                # 格式化等纯函数
└─ public/mockServiceWorker.js
```

## 命令

```bash
cd ui
npm ci                    # 依赖（CI/本地均可用）
npm run dev               # 默认代理 /api -> 127.0.0.1:8080
VITE_MOCK=1 npm run dev   # 无 BFF 时用 MSW 假数据预览（截图/走查）
npm run lint              # CI
npm run typecheck         # CI（tsc -b）
npm run test              # CI（vitest）
npm run build             # CI（tsc -b + vite build）
```

纪律（owner 2026-12-25 批准的本条线例外）：本地允许 `npm install` 与
`npm run dev`（含用 Orca 内置浏览器截图自查）；**lint/typecheck/test/build
仍只在 GitHub Actions 跑**，本地不执行。其余仓库纪律不变。

## shadcn/ui 使用约定

官方 skill 装在用户级 `~/.agents/skills/shadcn`（不进仓库）：

```bash
npx skills add shadcn/ui --skill shadcn -a pi -g --bypass-audit
```

每个任务先跑 `npx shadcn@latest info --json` 取 `base/aliases/tailwindVersion`，
再用 `docs/search/view` 查 API；`add` 后必须读生成文件并按官方 rules 校验
（`FieldGroup`+`Field`、语义色、`gap-*`、`data-icon`、Dialog 必须有 Title）。
更新组件只走 `add --dry-run` + `add --diff`，禁止手拉 GitHub 源文件、禁止未经
批准 `--overwrite`。

可选 MCP（非必需）：`.pi/mcp.json` 配 `npx shadcn@latest mcp`，`cwd` 指到 `ui/`。

## 生产托管（`MANGER_UI_DIR`）

生产环境由同一个 `python -m manger` 进程同时提供 UI 与 API，不引入 Node、
不需要第二个静态服务器：

```bash
# /etc/probe-ui/env
MANGER_UI_DIR=/opt/probe-ui/ui
```

- `dist` 来源：CI（`.github/workflows/ui.yml`）构建后上传 `ui-dist` artifact，
  发布时把产物解到 `/opt/probe-ui/ui`（目录里必须有 `index.html`）。
- 留空 = 不托管任何静态资源，BFF 行为与之前完全一致（只有 API）。
- 启动时只解析 `Path(...).expanduser().resolve()`；目录不存在或没有 `index.html`
  **只写日志告警**并退化为纯 API 模式（`GET /` 是 JSON 404），不创建目录、不退出。
- 只服务 `GET`/`HEAD`；`/api/**` 永远先命中 FastAPI 路由（未知 API 路径仍是 JSON 封套 404，
  `/api/ui/v1/healthz`、`/api/ui/v1/openapi.json` 不被遮蔽），写方法保持原有 404/405。
- History 路由（`/`、`/login`、`/rules`、`/logs`、`/settings`）命中不到文件时回退
  `index.html`；`resolve()` 后必须仍在 `ui_dir` 内，`..`、绝对路径注入、越界符号链接
  一律拒绝，目录不列清单。
- 缓存：`index.html` 为 `no-cache`（保证发版即生效），`assets/*` 可长缓存。
- 静态响应不带 Cookie，也不经过会话/CSRF 依赖。

反向代理（可选）：Nginx 也可以自己托管 `dist` 并把 `/api/` 反代到 BFF；
两者选一即可，同时开启时以 Nginx 优先（BFF 那份静态就不用了，把 `MANGER_UI_DIR` 留空）。

`python -m manger --check` 会回显 `ui_dir`（只回显配置值，不要求目录存在、也不创建目录）。

## 五个闭环状态

| 页面            | 路由        | 状态                                                 |
| --------------- | ----------- | ---------------------------------------------------- |
| 登录/首次初始化 | `/login`    | 已实现（口令 + bootstrap token）                     |
| 概览            | `/`         | 已实现（离线态、5s 轮询、15m 趋势、系统/采样器信息） |
| 规则            | `/rules`    | 已实现（列表/筛选/增删改/批量/导入导出）             |
| 日志            | `/logs`     | 已实现（level/since/q/limit + 503 降级）             |
| 设置            | `/settings` | 已实现（只读参数 + capabilities + 改口令）           |

## 契约与数据

- 唯一契约：BFF `GET /api/ui/v1/openapi.json`；当前 `src/api/types.ts` 为手写子集，
  待 BFF 可在 CI 启动后改为 `openapi-typescript` 生成并做漂移检查。
- 会话：HttpOnly Cookie + `X-CSRF-Token`；CSRF token 只存内存，不落 localStorage。
- 轮询：概览 5s；后续接入 `?since_ms=` 与 `cached` 语义复用上次数据。
- 离线态：`probe.available=false` 时保留页面结构、显示错误码，不跳错误页。

## CI

`.github/workflows/ui.yml`（path filter `ui/**`）：repo hygiene → `npm ci` →
lint → typecheck → vitest（jsdom 组件）→ Playwright e2e（五闭环，MSW）→ build →
上传 `ui-dist` 与 `playwright-report`。另有 `openapi-contract` job：临时启动 BFF，
`npm run sync:openapi` 重新生成 `src/api/schema.d.ts` 后 `git diff --exit-code`。
与 `ci.yml`、`manger.yml`、`helper.yml` 相互独立。
