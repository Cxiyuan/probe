"""stats 采样：内存环形缓冲 + 历史窗口查询。

probe 的 /api/v1/stats 只有当前快照，UI 的趋势图由 BFF 自己采样。
P0 只保留内存（默认 5s × 1h）；P1 再落 stats_samples。

历史窗口超过 ``MAX_HISTORY_SAMPLES`` 条时按 ``stride = ceil(n / 5000)`` **等距降采样**，
并在结果里带 ``sampled``/``stride``：QA P1 要求「不得无标识丢数据」，所以不再用
``LIMIT 5000`` 把 24h/7d 窗口的尾部静默截掉。
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from manger.probe_client import ProbeClient, ProbeError
from manger.store import MAX_SAMPLE_QUERY_ROWS, StateStore

MAX_SAMPLES = 20000

# 单次历史查询返回的样本上限（与 ``store.MAX_SAMPLE_QUERY_ROWS`` 同口径）。
# 24h @5s ≈ 17k 条、7d ≈ 121k 条，都会超；超了就按 stride 等距降采样而不是截断。
MAX_HISTORY_SAMPLES = MAX_SAMPLE_QUERY_ROWS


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

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StatsSample:
        """从落库 JSON 复原；字段缺失/类型漂移一律降级为 0，不抛异常。"""

        def text(key: str) -> str:
            value = data.get(key)
            return value if isinstance(value, str) else ""

        return cls(
            ts_ms=_int(data.get("ts_ms")),
            uptime_ms=_int(data.get("uptime_ms")),
            captured_packets=_int(data.get("captured_packets")),
            captured_bytes=_int(data.get("captured_bytes")),
            matched_packets=_int(data.get("matched_packets")),
            filtered_out_packets=_int(data.get("filtered_out_packets")),
            accepted_packets=_int(data.get("accepted_packets")),
            queue_drops=_int(data.get("queue_drops")),
            all_down_drops=_int(data.get("all_down_drops")),
            captured_pps_1s=_int(data.get("captured_pps_1s")),
            engine=text("engine"),
            engine_state=text("engine_state"),
            engine_sent_packets=_int(data.get("engine_sent_packets")),
            engine_send_errors=_int(data.get("engine_send_errors")),
            engine_mtu_errors=_int(data.get("engine_mtu_errors")),
        )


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


@dataclass(frozen=True, slots=True)
class HistoryPage:
    """一次历史查询的结果：样本 + 来源 + 降采样标识（``sampled``/``stride``）。

    ``stride > 1`` 时 ``samples`` 是窗口内 ``total`` 条样本的等距子集：第 0 条、每
    ``stride`` 条一条、再加最后一条。调用方必须把这两个字段透给客户端，否则客户端
    无法区分「窗口只有这么多点」和「BFF 降采样了」。
    """

    samples: list[StatsSample]
    source: str
    sampled: bool
    stride: int


def stride_for(total: int, max_samples: int | None = None) -> int:
    """等距降采样的步长：``ceil(total / max_samples)``，不超上限时是 1。

    ``max_samples`` 缺省读模块级 ``MAX_HISTORY_SAMPLES``（运行时读，测试可 monkeypatch）。
    """

    limit = max(1, MAX_HISTORY_SAMPLES if max_samples is None else max_samples)
    if total <= limit:
        return 1
    return -(-total // limit)


def downsample(samples: Sequence[StatsSample], stride: int) -> list[StatsSample]:
    """等距取第 0 条起每 ``stride`` 条，并恒保留最后一条（窗口尾部不丢）。"""

    total = len(samples)
    if stride <= 1 or total <= 1:
        return list(samples)
    picked = list(samples[::stride])
    if picked[-1] is not samples[-1]:
        picked.append(samples[-1])
    return picked


class StatsSampler:
    def __init__(
        self,
        probe: ProbeClient,
        *,
        interval_s: float = 5.0,
        retention_s: int = 3600,
        persist_retention_s: int | None = None,
        store: StateStore | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if interval_s <= 0:
            raise ValueError("interval_s must be > 0")
        if retention_s <= 0:
            raise ValueError("retention_s must be > 0")
        persisted = retention_s if persist_retention_s is None else persist_retention_s
        if persisted < retention_s:
            raise ValueError("persist_retention_s must be >= retention_s")
        self._probe = probe
        self._interval_s = interval_s
        self._retention_s = retention_s
        self._persist_retention_s = persisted
        self._store = store
        self._clock = clock
        self._samples: deque[StatsSample] = deque(maxlen=MAX_SAMPLES)
        self._stop = False
        self._wake = asyncio.Event()
        self._errors = 0
        self._persist_errors = 0

    @property
    def interval_s(self) -> float:
        return self._interval_s

    @property
    def retention_s(self) -> int:
        return self._retention_s

    @property
    def errors(self) -> int:
        return self._errors

    @property
    def persist_retention_s(self) -> int:
        return self._persist_retention_s

    @property
    def history_retention_s(self) -> int:
        """历史查询可用的真实窗口：有库就用落库保留期。"""

        return self._persist_retention_s if self._store is not None else self._retention_s

    @property
    def persist_errors(self) -> int:
        return self._persist_errors

    def record(self, sample: StatsSample) -> None:
        """内存环形缓冲 + （可选）落库。落库失败只计数，不影响采样。"""

        self._evict(sample.ts_ms)
        self._samples.append(sample)
        if self._store is None:
            return
        try:
            self._store.insert_sample(
                sample.ts_ms,
                json.dumps(sample.to_dict(), separators=(",", ":")),
            )
        except sqlite3.Error:
            self._persist_errors += 1

    def history(self, window_s: int, now_ms: int | None = None) -> HistoryPage:
        """历史窗口：优先落库（支持 > 内存保留期），库不可用/无数据回退内存。

        window 内样本超过 ``MAX_HISTORY_SAMPLES`` 时先算 ``stride = ceil(n / 5000)``
        再让库做等距降采样：结果条数有界，但 ``sampled``/``stride`` 把「抽了多少」
        写清楚，不再像以前的 ``LIMIT 5000`` 一样静默丢掉窗口尾部。
        """

        now = int(self._clock() * 1000) if now_ms is None else now_ms
        if self._store is None:
            return self._memory_page(window_s, now)
        from_ms = now - window_s * 1000
        try:
            total = self._store.count_samples_since(from_ms)
            stride = stride_for(total)
            rows = self._store.list_samples(from_ms, stride=stride)
        except sqlite3.Error:
            self._persist_errors += 1
            return self._memory_page(window_s, now)
        samples: list[StatsSample] = []
        for _ts_ms, payload in rows:
            try:
                decoded = json.loads(payload)
            except json.JSONDecodeError:
                continue
            if isinstance(decoded, dict):
                samples.append(StatsSample.from_dict(decoded))
        if not samples:
            return self._memory_page(window_s, now)
        return HistoryPage(
            samples=samples,
            source="sqlite",
            sampled=stride > 1,
            stride=stride,
        )

    def _memory_page(self, window_s: int, now_ms: int) -> HistoryPage:
        window = self._window_from(window_s, now_ms)
        stride = stride_for(len(window))
        return HistoryPage(
            samples=downsample(window, stride),
            source="memory",
            sampled=stride > 1,
            stride=stride,
        )

    def _window_from(self, window_s: int, now_ms: int) -> list[StatsSample]:
        horizon = now_ms - window_s * 1000
        return [sample for sample in self._samples if sample.ts_ms >= horizon]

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
            except TimeoutError:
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
