import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import { SettingsPage } from "@/features/settings/settings-page"
import { mockFetch } from "@/test/fetch-mock"
import {
  degradedVersionFixture,
  fullSettingsFixture,
  settingsFixture,
  versionFixture,
} from "@/test/fixtures"
import { renderWithProviders } from "@/test/render"

const engineCheckBody = {
  checked_at_ms: 1_766_000_000_000,
  engines: [
    {
      engine: "zeek",
      veth: "zeek-out",
      peer: "zeek-in",
      state: "available",
      available: true,
      detail: "link up after check",
      effective_mtu: 1500,
      mtu_errors: 0,
      checked_at_ms: 1_766_000_000_000,
    },
  ],
}

describe("SettingsPage", () => {
  it("能力矩阵区分已开放与未开放，并给出未开放项的依赖", async () => {
    mockFetch({
      "/api/ui/v1/settings": { body: settingsFixture },
      "/api/ui/v1/version": { body: versionFixture },
    })

    renderWithProviders(<SettingsPage />, { route: "/settings" })

    expect(
      await screen.findByText("能力矩阵", { exact: true })
    ).toBeInTheDocument()

    expect(screen.getByText("已开放")).toBeInTheDocument()
    expect(screen.getByText("未开放")).toBeInTheDocument()
    expect(
      screen.getByText("修改管理口令", { selector: "span" })
    ).toBeInTheDocument()
    expect(
      screen.getByText("编辑探针配置", { selector: "span" })
    ).toBeInTheDocument()
    expect(
      screen.getByText(/依赖：probe --check-config \+ root helper/)
    ).toBeInTheDocument()
    // 只读参数仍在：口令最短长度取服务端返回。
    expect(screen.getByText("12 位")).toBeInTheDocument()
  })

  it("改口令两次输入不一致时展示错误且禁用提交", async () => {
    const fetchMock = mockFetch({
      "/api/ui/v1/settings": { body: settingsFixture },
      "/api/ui/v1/version": { body: versionFixture },
    })

    renderWithProviders(<SettingsPage />, { route: "/settings" })
    await screen.findByText("能力矩阵", { exact: true })

    const user = userEvent.setup()
    await user.type(screen.getByLabelText("当前口令"), "old-password-2026")
    await user.type(screen.getByLabelText("新口令"), "new-password-2026")
    await user.type(screen.getByLabelText("确认新口令"), "new-password-2027")

    expect(await screen.findByText("两次输入不一致")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "更新口令" })).toBeDisabled()
    // 不一致时不发 POST（mockFetch 未声明该路由，一发就会抛错）。
    expect(
      fetchMock.mock.calls.filter(([input]) =>
        String(input).includes("/settings/password")
      )
    ).toHaveLength(0)
  })

  it("版本卡显示 BFF/probe/helper、升级开关与 connector 未暴露", async () => {
    mockFetch({
      "/api/ui/v1/settings": { body: fullSettingsFixture },
      "/api/ui/v1/version": { body: versionFixture },
    })

    renderWithProviders(<SettingsPage />, { route: "/settings" })

    expect(
      await screen.findByText("组件版本", { exact: true })
    ).toBeInTheDocument()
    // 版本查询落定前卡里是 skeleton：等 BFF 行出现再断言其余字段。
    expect(await screen.findByText("0.0.0-test · P0")).toBeInTheDocument()
    // probe 版本在「probe」与「helper 看到的 probe 版本」两行各出现一次。
    expect(screen.getAllByText("v1.1.2-test")).toHaveLength(2)
    expect(screen.getByText("1.2.0-test")).toBeInTheDocument()
    expect(screen.getByText("contract-v1.5.0")).toBeInTheDocument()
    // helper 的升级开关（T-41 未落地时 upgrade_enabled=false）。
    expect(screen.getByText("未开启")).toBeInTheDocument()
    expect(screen.getByText("upgrade_enabled=false")).toBeInTheDocument()
    // connector 版本 probe/helper 都还没暴露：显式标注而不是留空。
    expect(screen.getByText("未暴露")).toBeInTheDocument()
    expect(
      screen.getByText(/not exposed by probe\/helper yet/)
    ).toBeInTheDocument()

    // 能力矩阵的中文标签补齐 logs_stream/audit/version/upgrade（upgrade 显示依赖）。
    expect(
      screen.getByText("日志实时尾随", { selector: "span" })
    ).toBeInTheDocument()
    expect(
      screen.getByText("操作审计", { selector: "span" })
    ).toBeInTheDocument()
    expect(
      screen.getByText("组件版本清单", { selector: "span" })
    ).toBeInTheDocument()
    expect(
      screen.getByText("升级 probe", { selector: "span" })
    ).toBeInTheDocument()
    expect(
      screen.getByText(/依赖：release artifacts \+ helper upgrade\.probe/)
    ).toBeInTheDocument()
  })

  it("probe/helper 不可用时版本卡降级展示而不是整卡失败", async () => {
    mockFetch({
      "/api/ui/v1/settings": { body: fullSettingsFixture },
      "/api/ui/v1/version": { body: degradedVersionFixture },
    })

    renderWithProviders(<SettingsPage />, { route: "/settings" })

    expect(
      await screen.findByText("部分组件不可用，已降级展示")
    ).toBeInTheDocument()
    expect(
      screen.getByText(/probe_unreachable · probe API is unreachable/)
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        /helper_unavailable · privileged helper is not available/
      )
    ).toBeInTheDocument()
    expect(screen.getAllByText("不可达").length).toBeGreaterThan(0)
    expect(screen.getAllByText("不可用").length).toBeGreaterThan(0)
    // 不是「版本信息加载失败」：端点本身就是 200 + 降级段。
    expect(screen.queryByText("版本信息加载失败")).not.toBeInTheDocument()
  })

  it("引擎自检 POST 后展示结果，并刷新概览缓存", async () => {
    const fetchMock = mockFetch({
      "/api/ui/v1/settings": { body: fullSettingsFixture },
      "/api/ui/v1/version": { body: versionFixture },
      "/api/ui/v1/engines/zeek/check": { body: engineCheckBody },
    })

    const { queryClient } = renderWithProviders(<SettingsPage />, {
      route: "/settings",
    })
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries")
    await screen.findByText("组件版本", { exact: true })

    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "检查 zeek 引擎" }))

    expect(await screen.findByText("link up after check")).toBeInTheDocument()
    expect(screen.getByText("1,500")).toBeInTheDocument()

    const call = fetchMock.mock.calls.find(([input]) =>
      String(input).includes("/engines/zeek/check")
    )
    expect(call?.[1]?.method).toBe("POST")
    // 成功后失效概览（引擎卡/统计卡都在 /overview 里）；不断言 query 状态，
    // 因为测试的 gcTime=0 会把无观察者的 query 立刻回收。
    await waitFor(() =>
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ["overview"] })
    )
  })

  it("引擎自检失败时展示 BFF 错误封套", async () => {
    mockFetch({
      "/api/ui/v1/settings": { body: fullSettingsFixture },
      "/api/ui/v1/version": { body: versionFixture },
      "/api/ui/v1/engines/zeek/check": {
        status: 502,
        body: {
          error: {
            code: "probe_unreachable",
            message: "probe API is unreachable",
          },
        },
      },
    })

    renderWithProviders(<SettingsPage />, { route: "/settings" })
    await screen.findByText("组件版本", { exact: true })

    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "检查 zeek 引擎" }))

    expect(await screen.findByText("引擎自检失败")).toBeInTheDocument()
    expect(screen.getByText(/probe API is unreachable/)).toBeInTheDocument()
  })

  it("engine_check 未开放时按钮禁用并显示依赖", async () => {
    mockFetch({
      "/api/ui/v1/settings": { body: settingsFixture },
      "/api/ui/v1/version": { body: versionFixture },
    })

    renderWithProviders(<SettingsPage />, { route: "/settings" })
    await screen.findByText("组件版本", { exact: true })

    expect(
      screen.getByRole("button", { name: "检查 zeek 引擎" })
    ).toBeDisabled()
    expect(
      screen.getByText(/未开放：依赖 设置页未声明 engine_check 能力/)
    ).toBeInTheDocument()
  })
})
