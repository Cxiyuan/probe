import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it } from "vitest"

import { MAX_DRAFT_BYTES } from "@/api/config"
import { ConfigPage } from "@/features/config/config-page"
import {
  activeRevisionFixture,
  configDraftFixture,
  configSettingsFixture,
  configTemplateFixture,
  redactedConfigTemplateFixture,
  settingsFixture,
} from "@/test/fixtures"
import { mockFetch } from "@/test/fetch-mock"
import { renderWithProviders } from "@/test/render"

const draftShort = configDraftFixture.revision.slice(0, 12)

function baseRoutes() {
  return {
    "/api/ui/v1/settings": { body: configSettingsFixture },
    "/api/ui/v1/config": { body: configTemplateFixture },
    "/api/ui/v1/config/draft": {
      body: configDraftFixture,
    },
    "/api/ui/v1/config/revisions": {
      body: {
        revisions: [activeRevisionFixture],
        active: activeRevisionFixture.revision,
      },
    },
  }
}

describe("ConfigPage", () => {
  it("渲染草稿正文、revision 与历史版本", async () => {
    mockFetch({
      ...baseRoutes(),
      "/api/ui/v1/config/revisions": {
        body: {
          revisions: [
            activeRevisionFixture,
            {
              revision: configDraftFixture.revision,
              size: configDraftFixture.size,
              created_at: activeRevisionFixture.created_at,
            },
          ],
          active: activeRevisionFixture.revision,
        },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })

    expect(
      await screen.findByRole("heading", { name: "配置" })
    ).toBeInTheDocument()
    expect(await screen.findByLabelText("配置草稿 JSON")).toHaveValue(
      configDraftFixture.content
    )
    expect(screen.getByText("当前草稿")).toBeInTheDocument()
    expect(screen.getAllByText(draftShort).length).toBeGreaterThan(0)
    expect(screen.getByText("active")).toBeInTheDocument()
    expect(screen.getAllByRole("button", { name: /^回滚到/ })).toHaveLength(2)
    expect(screen.getByText("尚未校验。")).toBeInTheDocument()
  })

  it("保存草稿后用 revision 校验，并优先展示 422 的 stderr_tail", async () => {
    const fetchMock = mockFetch({
      "/api/ui/v1/settings": { body: configSettingsFixture },
      "/api/ui/v1/config": { body: configTemplateFixture },
      "/api/ui/v1/config/draft": (_path, init) =>
        init?.method === "PUT"
          ? { body: configDraftFixture }
          : {
              status: 404,
              body: {
                error: { code: "draft_not_found", message: "还没有草稿" },
              },
            },
      "/api/ui/v1/config/revisions": {
        body: {
          revisions: [activeRevisionFixture],
          active: activeRevisionFixture.revision,
        },
      },
      "/api/ui/v1/config/validate": {
        status: 422,
        body: {
          error: {
            code: "config_invalid",
            message: "配置校验未通过",
            detail: {
              stderr_tail: "probe: line 3: unknown key 'snaplen'",
              exit_code: 2,
            },
          },
        },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })

    const editor = await screen.findByLabelText("配置草稿 JSON")
    expect(editor).toHaveValue(
      JSON.stringify(configTemplateFixture.config, null, 2)
    )
    // 404 draft_not_found 是“还没有草稿”（可新建），不是加载失败。
    expect(screen.queryByText(/草稿加载失败/)).not.toBeInTheDocument()

    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "保存草稿" }))
    expect(await screen.findByText(draftShort)).toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: "校验" }))
    expect(await screen.findByText(/unknown key 'snaplen'/)).toBeInTheDocument()

    const validateCall = fetchMock.mock.calls.find(([input]) =>
      String(input).includes("/config/validate")
    )
    expect(validateCall).toBeDefined()
    // 保存过且正文未改动：校验必须走 revision，而不是把正文再传一遍。
    expect(String(validateCall?.[1]?.body)).toContain(
      configDraftFixture.revision
    )
  })

  it("能力不可用时禁用写操作并显示 requires", async () => {
    mockFetch({
      "/api/ui/v1/settings": { body: settingsFixture },
      "/api/ui/v1/config": { body: configTemplateFixture },
      "/api/ui/v1/config/draft": {
        status: 404,
        body: {
          error: { code: "draft_not_found", message: "还没有草稿" },
        },
      },
      "/api/ui/v1/config/revisions": {
        body: { revisions: [], active: null },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })

    const editor = await screen.findByLabelText("配置草稿 JSON")
    expect(screen.getByText("部分配置能力未开放")).toBeInTheDocument()
    expect(
      screen.getByText(/编辑探针配置：依赖 probe --check-config/)
    ).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "保存草稿" })).toBeDisabled()
    expect(screen.getByRole("button", { name: "校验" })).toBeDisabled()
    expect(screen.getByRole("button", { name: "应用" })).toBeDisabled()
    expect(screen.getByRole("button", { name: "重启探针" })).toBeDisabled()
    expect(editor).toHaveAttribute("readonly")
  })

  it("正文超过 48 KiB 时显示字节数并禁用保存", async () => {
    mockFetch({
      ...baseRoutes(),
      "/api/ui/v1/config/draft": {
        status: 404,
        body: {
          error: { code: "draft_not_found", message: "还没有草稿" },
        },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })
    const editor = await screen.findByLabelText("配置草稿 JSON")

    fireEvent.change(editor, {
      target: {
        value: JSON.stringify({
          capture: { interface: "eth1" },
          padding: "x".repeat(MAX_DRAFT_BYTES),
        }),
      },
    })

    expect(await screen.findByText(/草稿超过 48 KiB/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "保存草稿" })).toBeDisabled()
    expect(editor).toHaveAttribute("aria-invalid", "true")
  })

  it("应用返回 detail.applied=true 时提示“已应用，重启失败”而不是失败", async () => {
    mockFetch({
      ...baseRoutes(),
      "/api/ui/v1/config/apply": {
        status: 500,
        body: {
          error: {
            code: "helper_error",
            message: "配置已写入但重启失败",
            detail: {
              applied: true,
              stderr_tail: "systemctl restart probe.service: Job failed",
            },
          },
        },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })
    await screen.findByLabelText("配置草稿 JSON")

    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "应用" }))
    expect(await screen.findByText("应用草稿？")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "应用配置" }))

    expect(await screen.findByText("已应用，重启失败")).toBeInTheDocument()
    expect(screen.getByText(/Job failed/)).toBeInTheDocument()
    expect(screen.queryByText("应用配置失败")).not.toBeInTheDocument()
  })

  it("草稿查询失败时不回退脱敏有效配置，并禁用保存/校验/应用", async () => {
    mockFetch({
      "/api/ui/v1/settings": { body: configSettingsFixture },
      "/api/ui/v1/config": { body: configTemplateFixture },
      "/api/ui/v1/config/draft": {
        status: 500,
        body: {
          error: { code: "internal_error", message: "草稿库不可用" },
        },
      },
      "/api/ui/v1/config/revisions": {
        body: {
          revisions: [activeRevisionFixture],
          active: activeRevisionFixture.revision,
        },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })

    expect(
      await screen.findByText("草稿加载失败，已暂停保存/校验/应用")
    ).toBeInTheDocument()
    expect(screen.getByText(/草稿库不可用/)).toBeInTheDocument()

    // W27 P1 #2：draft 失败不能拿 effective config 顶替（它是脱敏模板）。
    const editor = screen.getByLabelText("配置草稿 JSON")
    expect(editor).toHaveValue("")
    expect(editor).toHaveAttribute("readonly")
    expect(screen.getByRole("button", { name: "保存草稿" })).toBeDisabled()
    expect(screen.getByRole("button", { name: "校验" })).toBeDisabled()
    expect(screen.getByRole("button", { name: "应用" })).toBeDisabled()
    // 失败态必须能重试，而不是让用户去刷新整页。
    expect(screen.getByRole("button", { name: "重试" })).toBeInTheDocument()
  })

  it("历史版本未加载成功前禁用应用，不默默略过 expected_revision", async () => {
    // W27 P1 #4：revisions 失败时 active 未知，以前会不传 expected_revision
    // 直接 apply（没有乐观锁）。现在必须禁用，等重试成功。
    mockFetch({
      ...baseRoutes(),
      "/api/ui/v1/config/revisions": {
        status: 503,
        body: {
          error: { code: "helper_unavailable", message: "helper 不可用" },
        },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })
    await screen.findByLabelText("配置草稿 JSON")

    const apply = screen.getByRole("button", { name: "应用" })
    expect(apply).toBeDisabled()
    // revisions 查询带 retry: 1，要等退避结束才会变成 error。
    expect(
      await screen.findByText("历史版本加载失败", {}, { timeout: 3000 })
    ).toBeInTheDocument()
    expect(apply).toHaveAttribute("title", "历史版本加载失败，重试后再应用")
  })

  it("active 已知（空串）时也显式提交 expected_revision，由 BFF 决定省略", async () => {
    const fetchMock = mockFetch({
      ...baseRoutes(),
      "/api/ui/v1/config/revisions": { body: { revisions: [], active: "" } },
      "/api/ui/v1/config/apply": {
        body: {
          path: "/xbits/etc/probe.json",
          revision: configDraftFixture.revision,
          previous_revision: "",
          backup: null,
          restarted: false,
          draft_revision: configDraftFixture.revision,
        },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })
    await screen.findByLabelText("配置草稿 JSON")

    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "应用" }))
    await screen.findByText("应用草稿？")
    await user.click(screen.getByRole("button", { name: "应用配置" }))

    await waitFor(() => {
      expect(
        fetchMock.mock.calls.some(([input]) =>
          String(input).includes("/config/apply")
        )
      ).toBe(true)
    })
    const applyCall = fetchMock.mock.calls.find(([input]) =>
      String(input).includes("/config/apply")
    )
    expect(JSON.parse(String(applyCall?.[1]?.body))).toMatchObject({
      revision: configDraftFixture.revision,
      expected_revision: "",
    })
  })

  it("回滚请求重启但 helper 未重启时提示“已回滚，但未重启”", async () => {
    // W27 P1 #3：restarted=false 不能笼统报“已回滚”，探针仍在跑旧配置。
    const activeShort = activeRevisionFixture.revision.slice(0, 12)
    const rollbackPath = `/api/ui/v1/config/revisions/${activeRevisionFixture.revision}/rollback`
    mockFetch({
      ...baseRoutes(),
      [rollbackPath]: {
        body: {
          path: "/xbits/etc/probe.json",
          revision: activeRevisionFixture.revision,
          previous_revision: configDraftFixture.revision,
          backup: null,
          restarted: false,
          rolled_back_from: configDraftFixture.revision,
        },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })
    await screen.findByLabelText("配置草稿 JSON")

    const user = userEvent.setup()
    await user.click(
      screen.getByRole("button", { name: `回滚到 ${activeShort}` })
    )
    const dialog = await screen.findByRole("alertdialog")
    // 对话框里只有一个 checkbox：回滚后重启探针。
    await user.click(within(dialog).getByRole("checkbox"))
    await user.click(within(dialog).getByRole("button", { name: "回滚" }))

    expect(await screen.findByText("已回滚，但未重启")).toBeInTheDocument()
    expect(screen.getByText(/HELPER_ALLOW_RESTART 关闭/)).toBeInTheDocument()
    expect(screen.queryByText("配置已回滚")).not.toBeInTheDocument()
  })

  it("apply_busy 提示“helper 忙，可重试”，不会误报成版本冲突", async () => {
    // W27 P2 #7：apply_busy 也是 409 helper_error，语义是可重试。
    mockFetch({
      ...baseRoutes(),
      "/api/ui/v1/config/apply": {
        status: 409,
        body: {
          error: {
            code: "helper_error",
            message: "another apply is running",
            detail: { helper_code: "apply_busy" },
          },
        },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })
    await screen.findByLabelText("配置草稿 JSON")

    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "应用" }))
    await screen.findByText("应用草稿？")
    await user.click(screen.getByRole("button", { name: "应用配置" }))

    expect(await screen.findByText("helper 忙，可重试")).toBeInTheDocument()
    expect(screen.queryByText("活动版本已变化，未应用")).not.toBeInTheDocument()
  })

  it("api.token 是脱敏占位符时显著提示并禁用保存/校验/应用", async () => {
    mockFetch({
      "/api/ui/v1/settings": { body: configSettingsFixture },
      "/api/ui/v1/config": { body: redactedConfigTemplateFixture },
      "/api/ui/v1/config/draft": {
        status: 404,
        body: {
          error: { code: "draft_not_found", message: "还没有草稿" },
        },
      },
      "/api/ui/v1/config/revisions": {
        body: { revisions: [], active: "" },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })
    const editor = await screen.findByLabelText("配置草稿 JSON")
    const redactedContent = JSON.stringify(
      redactedConfigTemplateFixture.config,
      null,
      2
    )
    expect(editor).toHaveValue(redactedContent)
    expect(
      screen.getByText("api.token 是脱敏占位符 <redacted>")
    ).toBeInTheDocument()
    expect(screen.getByText(/重新输入真实 token/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "保存草稿" })).toBeDisabled()
    expect(screen.getByRole("button", { name: "校验" })).toBeDisabled()
    expect(screen.getByRole("button", { name: "应用" })).toBeDisabled()
    expect(editor).toHaveAttribute("aria-invalid", "true")

    // 删掉 api.token 后先拦解除：保存/校验重新可用（应用仍需要先存草稿）。
    const parsed = JSON.parse(redactedContent) as {
      api?: { token?: string }
    }
    delete parsed.api?.token
    fireEvent.change(editor, {
      target: { value: JSON.stringify(parsed, null, 2) },
    })
    expect(screen.queryByText(/脱敏占位符/)).not.toBeInTheDocument()
    expect(screen.getByRole("button", { name: "保存草稿" })).toBeEnabled()
    expect(screen.getByRole("button", { name: "校验" })).toBeEnabled()
  })

  it("connector_state / suricata 的 v1.5 提示随正文更新，但不阻止保存", async () => {
    mockFetch({
      "/api/ui/v1/settings": { body: configSettingsFixture },
      "/api/ui/v1/config": { body: configTemplateFixture },
      "/api/ui/v1/config/draft": {
        status: 404,
        body: {
          error: { code: "draft_not_found", message: "还没有草稿" },
        },
      },
      "/api/ui/v1/config/revisions": {
        body: { revisions: [], active: "" },
      },
    })

    renderWithProviders(<ConfigPage />, { route: "/config" })
    const editor = await screen.findByLabelText("配置草稿 JSON")

    expect(screen.getByText("contract-v1.5.0 配置段")).toBeInTheDocument()
    expect(
      screen.getByText("connector_state.control_business")
    ).toBeInTheDocument()
    expect(screen.getByText("suricata.enabled")).toBeInTheDocument()

    fireEvent.change(editor, {
      target: {
        value: JSON.stringify(
          {
            capture: { interface: "eth1" },
            connector_state: { enabled: true, control_business: false },
            spool: { handoff_enabled: false },
            suricata: { enabled: true },
          },
          null,
          2
        ),
      },
    })

    expect(
      await screen.findByText("suricata.enabled 需要 spool.handoff_enabled")
    ).toBeInTheDocument()
    expect(screen.getByText("connector 只观测，不会停业务")).toBeInTheDocument()
    // 允许的组合：只提示后果，不阻止保存。
    expect(screen.getByRole("button", { name: "保存草稿" })).toBeEnabled()
  })
})
