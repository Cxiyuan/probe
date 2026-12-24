const BYTE_UNITS = ["B", "KiB", "MiB", "GiB", "TiB"] as const

export function formatNumber(value: number | undefined | null): string {
  if (value === undefined || value === null || Number.isNaN(value)) {
    return "—"
  }
  return new Intl.NumberFormat("zh-CN").format(value)
}

export function formatBytes(value: number | undefined | null): string {
  if (value === undefined || value === null || Number.isNaN(value)) {
    return "—"
  }
  let amount = Math.max(0, value)
  let unit = 0
  while (amount >= 1024 && unit < BYTE_UNITS.length - 1) {
    amount /= 1024
    unit += 1
  }
  const digits = unit === 0 ? 0 : amount >= 100 ? 0 : amount >= 10 ? 1 : 2
  return `${amount.toFixed(digits)} ${BYTE_UNITS[unit]}`
}

export function formatDuration(ms: number | undefined | null): string {
  if (ms === undefined || ms === null || Number.isNaN(ms)) {
    return "—"
  }
  const totalSeconds = Math.floor(Math.max(0, ms) / 1000)
  const days = Math.floor(totalSeconds / 86_400)
  const hours = Math.floor((totalSeconds % 86_400) / 3_600)
  const minutes = Math.floor((totalSeconds % 3_600) / 60)
  const seconds = totalSeconds % 60
  if (days > 0) {
    return `${days} 天 ${hours} 小时`
  }
  if (hours > 0) {
    return `${hours} 小时 ${minutes} 分`
  }
  if (minutes > 0) {
    return `${minutes} 分 ${seconds} 秒`
  }
  return `${seconds} 秒`
}

export function formatTime(ms: number | undefined | null): string {
  if (ms === undefined || ms === null || Number.isNaN(ms)) {
    return "—"
  }
  return new Intl.DateTimeFormat("zh-CN", {
    hour12: false,
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(new Date(ms))
}

export function formatClock(ms: number): string {
  return new Intl.DateTimeFormat("zh-CN", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(new Date(ms))
}

export function formatRelative(ms: number | undefined | null): string {
  if (ms === undefined || ms === null || Number.isNaN(ms)) {
    return "—"
  }
  const seconds = Math.round((Date.now() - ms) / 1000)
  if (seconds < 2) {
    return "刚刚"
  }
  if (seconds < 60) {
    return `${seconds} 秒前`
  }
  return formatTime(ms)
}

export function formatIso(value: string | undefined | null): string {
  if (!value) {
    return "—"
  }
  const ms = Date.parse(value)
  return Number.isNaN(ms) ? value : formatTime(ms)
}
