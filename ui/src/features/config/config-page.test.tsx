import { fireEvent, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it } from "vitest"

import { MAX_DRAFT_BYTES } from "@/api/config"
import { ConfigPage } from "@/features/config/config-page"
import {
  activeRevisionFixture,
  configDraftFixture,
  configSettingsFixture,
  configTemplateFixture,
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
})
