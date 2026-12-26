import { vi } from "vitest"

/**
 * EventSource 的测试替身：jsdom 没有实现 SSE，`src/api/logs-stream.ts` 只依赖
 * `addEventListener`/`readyState`/`close`，所以用最小实现就能覆盖
 * 打开/消息/服务端错误帧/连接失败/关闭五条路径。
 *
 * 不依赖 MSW：MSW 的 fetch/XHR 拦截不覆盖 EventSource，用它测 SSE 只会测到假象。
 */

type Listener = (event: Event) => void

export class FakeEventSource {
  static readonly CONNECTING = 0
  static readonly OPEN = 1
  static readonly CLOSED = 2

  static instances: FakeEventSource[] = []

  readonly url: string
  readyState = FakeEventSource.CONNECTING
  closed = false
  private listeners = new Map<string, Set<Listener>>()

  constructor(url: string) {
    this.url = url
    FakeEventSource.instances.push(this)
  }

  addEventListener(type: string, listener: Listener): void {
    const set = this.listeners.get(type) ?? new Set<Listener>()
    set.add(listener)
    this.listeners.set(type, set)
  }

  removeEventListener(type: string, listener: Listener): void {
    this.listeners.get(type)?.delete(listener)
  }

  close(): void {
    this.closed = true
    this.readyState = FakeEventSource.CLOSED
  }

  private dispatch(type: string, event: Event): void {
    this.listeners.get(type)?.forEach((listener) => listener(event))
  }

  /** 建流成功（`onopen`）。 */
  open(): void {
    this.readyState = FakeEventSource.OPEN
    this.dispatch("open", new Event("open"))
  }

  /** 一条日志帧（`data: {ts,level,unit,message}`）。 */
  message(data: unknown): void {
    this.readyState = FakeEventSource.OPEN
    this.dispatch(
      "message",
      new MessageEvent("message", {
        data: typeof data === "string" ? data : JSON.stringify(data),
      })
    )
  }

  /** BFF 主动收流：`event: error` + data（JSON 错误封套）。 */
  serverError(payload: unknown): void {
    this.dispatch(
      "error",
      new MessageEvent("error", { data: JSON.stringify(payload) })
    )
  }

  /** 建流失败（429/503/网络）：浏览器给不带 data 的 error 事件且连接关闭。 */
  fail(): void {
    this.readyState = FakeEventSource.CLOSED
    this.dispatch("error", new Event("error"))
  }

  /** 网络抖动：EventSource 会自行重连（readyState 回到 CONNECTING）。 */
  reconnect(): void {
    this.readyState = FakeEventSource.CONNECTING
    this.dispatch("error", new Event("error"))
  }
}

/** 安装替身并清空上一用例留下的实例。 */
export function installFakeEventSource(): typeof FakeEventSource {
  FakeEventSource.instances = []
  vi.stubGlobal("EventSource", FakeEventSource)
  return FakeEventSource
}
