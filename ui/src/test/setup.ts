import { cleanup } from "@testing-library/react"
import "@testing-library/jest-dom/vitest"
import { afterEach, vi } from "vitest"

// 每个用例后卸载 React 树并还原 fetch，避免缓存/全局桩串到下一个用例。
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

// jsdom 没实现这些浏览器 API，Base UI（Select/Dialog）在挂载阶段会用到。
class ResizeObserverStub implements ResizeObserver {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
}

if (!("ResizeObserver" in window)) {
  Object.defineProperty(window, "ResizeObserver", {
    writable: true,
    value: ResizeObserverStub,
  })
}

if (typeof window.matchMedia !== "function") {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }),
  })
}

if (typeof window.HTMLElement.prototype.scrollIntoView !== "function") {
  window.HTMLElement.prototype.scrollIntoView = () => {}
}

if (typeof window.Element.prototype.hasPointerCapture !== "function") {
  window.Element.prototype.hasPointerCapture = () => false
}

if (typeof window.Element.prototype.setPointerCapture !== "function") {
  window.Element.prototype.setPointerCapture = () => {}
}

if (typeof window.Element.prototype.releasePointerCapture !== "function") {
  window.Element.prototype.releasePointerCapture = () => {}
}
