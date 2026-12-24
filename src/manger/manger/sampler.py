"""stats 采样：内存环形缓冲 + 历史窗口查询。

probe 的 /api/v1/stats 只有当前快照，UI 的趋势图由 BFF 自己采样。
P0 只保留内存（默认 5s × 1h）；P1 再落 stats_samples。
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from typing import Any

from manger.probe_client import ProbeClient, ProbeError

MAX_SAMPLES = 20000


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    return value if isinstance(value, int) else default


def _counter(container: Mapping[str, Any], key: str) -> int:
    return _int(_mapping(container.get(key)).get("packets"))


def _counter_bytes(container: Mapping[str, Any], key: str) -> int:
    return _int(_mapping(container.get(key)).get("bytes"))


def _first_engine(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    engines = payload.get("engines")
    if isinstance(engines, list) and engines:
        return _mapping(engines[0])
    return {}


@dataclass(frozen=True, slots=True)
class StatsSample:
    ts_ms: int
    uptime_ms: int
    captured_packets: int
    captured_bytes: int
    matched_packets: int
    filtered_out_packets: int
    accepted_packets: int
    queue_drops: int
    all_down_drops: int
    captured_pps_1s: int
    engine: str
    engine_state: str
    engine_sent_packets: int
    engine_send_errors: int
    engine_mtu_errors: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_sample(
    stats: Mapping[str, Any], engines: Mapping[str, Any], now_ms: int
) -> StatsSample:
    rates = _mapping(stats.get("rates"))
    captured_rates = _mapping(rates.get("captured"))
    last_1s = _mapping(captured_rates.get("last_1s"))
    stats_engine = _first_engine(stats)
    engines_engine = _first_engine(engines)
    return StatsSample(
        ts_ms=now_ms,
        uptime_ms=_int(stats.get("uptime_ms")),
        captured_packets=_counter(stats, "captured"),
        captured_bytes=_counter_bytes(stats, "captured"),
        matched_packets=_counter(stats, "matched"),
        filtered_out_packets=_counter(stats, "filtered_out"),
        accepted_packets=_counter(stats, "accepted"),
        queue_drops=_counter(stats, "queue_drops"),
        all_down_drops=_counter(stats, "all_down_drops"),
        captured_pps_1s=_int(last_1s.get("packets")),
        engine=str(stats_engine.get("engine", "")),
        engine_state=str(engines_engine.get("state", "")),
        engine_sent_packets=_counter(stats_engine, "sent"),
        engine_send_errors=_counter(stats_engine, "send_errors"),
        engine_mtu_errors=_counter(stats_engine, "mtu_errors"),
    )


class StatsSampler:
    def __init__(
        self,
        probe: ProbeClient,
        *,
        interval_s: float = 5.0,
        retention_s: int = 3600,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if interval_s <= 0:
            raise ValueError("interval_s must be > 0")
        if retention_s <= 0:
            raise ValueError("retention_s must be > 0")
        self._probe = probe
        self._interval_s = interval_s
        self._retention_s = retention_s
        self._clock = clock
        self._samples: deque[StatsSample] = deque(maxlen=MAX_SAMPLES)
        self._stop = False
        self._wake = asyncio.Event()
        self._errors = 0

    @property
    def interval_s(self) -> float:
        return self._interval_s

    @property
    def retention_s(self) -> int:
        return self._retention_s

    @property
    def errors(self) -> int:
        return self._errors

    def record(self, sample: StatsSample) -> None:
        """供测试与 P1 落库路径复用。"""

        self._evict(sample.ts_ms)
        self._samples.append(sample)

    def _evict(self, now_ms: int) -> None:
        horizon = now_ms - self._retention_s * 1000
        while self._samples and self._samples[0].ts_ms < horizon:
            self._samples.popleft()

    async def collect_once(self) -> StatsSample | None:
        try:
            stats = await self._probe.stats()
            engines = await self._probe.engines()
        except ProbeError:
            self._errors += 1
            return None
        if stats.status != 200 or engines.status != 200:
            self._errors += 1
            return None
        sample = build_sample(
            _mapping(stats.body),
            _mapping(engines.body),
            int(self._clock() * 1000),
        )
        self.record(sample)
        return sample

    async def run(self) -> None:
        """采样主循环；任何异常只计数，不退出（AC-20）。"""

        while not self._stop:
            try:
                await self.collect_once()
            except Exception:  # 采样失败不能拖死采样器
                self._errors += 1
            if self._stop:
                break
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=self._interval_s)
            except asyncio.TimeoutError:
                continue

    def request_stop(self) -> None:
        self._stop = True
        self._wake.set()

    def snapshot(self, window_s: int | None = None) -> list[StatsSample]:
        if not self._samples:
            return []
        if window_s is None:
            return list(self._samples)
        horizon = self._samples[-1].ts_ms - window_s * 1000
        return [sample for sample in self._samples if sample.ts_ms >= horizon]

    def last(self) -> StatsSample | None:
        return self._samples[-1] if self._samples else None


def parse_window(text: str, *, retention_s: int) -> int:
    """解析 ``30s`` / ``15m`` / ``1h``；非法抛 ValueError。"""

    value = text.strip()
    if not value:
        raise ValueError("empty window")
    unit = value[-1]
    digits = value[:-1]
    if unit not in {"s", "m", "h"} or not digits.isdigit():
        raise ValueError("window must look like 30s, 15m or 1h")
    amount = int(digits, 10)
    if amount <= 0:
        raise ValueError("window must be positive")
    seconds = amount * {"s": 1, "m": 60, "h": 3600}[unit]
    return min(seconds, retention_s)
