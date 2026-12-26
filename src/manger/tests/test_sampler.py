"""采样器：报文抽取、窗口/保留期、故障不退出。"""

from __future__ import annotations

import asyncio
import sqlite3
import time
from collections.abc import Callable
from itertools import pairwise
from pathlib import Path

import httpx
import pytest

from manger.probe_client import ProbeClient
from manger.sampler import (
    StatsSample,
    StatsSampler,
    build_sample,
    downsample,
    parse_window,
    stride_for,
)
from manger.store import StateStore
from tests.conftest import ENGINES_PAYLOAD, STATS_PAYLOAD, FakeProbe

Handler = Callable[[httpx.Request], httpx.Response]


def _probe(handler: Handler) -> ProbeClient:
    return ProbeClient("http://127.0.0.1:8787", transport=httpx.MockTransport(handler))


def test_build_sample_extracts_counters() -> None:
    sample = build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, 1_700_000_000_000)
    assert sample.ts_ms == 1_700_000_000_000
    assert sample.uptime_ms == 123456
    assert sample.captured_packets == 1000
    assert sample.captured_bytes == 64000
    assert sample.matched_packets == 900
    assert sample.filtered_out_packets == 100
    assert sample.accepted_packets == 900
    assert sample.queue_drops == 3
    assert sample.all_down_drops == 1
    assert sample.captured_pps_1s == 10
    assert sample.engine == "zeek"
    assert sample.engine_state == "available"
    assert sample.engine_sent_packets == 880
    assert sample.engine_send_errors == 2
    assert sample.engine_mtu_errors == 1


def test_build_sample_tolerates_missing_fields() -> None:
    sample = build_sample({}, {}, 5)
    assert sample.ts_ms == 5
    assert sample.captured_packets == 0
    assert sample.engine == ""
    assert sample.engine_state == ""


def test_sample_roundtrip() -> None:
    sample = build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, 1_700_000_000_000)
    restored = StatsSample.from_dict(sample.to_dict())
    assert restored == sample


def test_sample_from_dict_tolerates_garbage() -> None:
    restored = StatsSample.from_dict(
        {"ts_ms": "nope", "engine": 7, "captured_packets": True}
    )
    assert restored.ts_ms == 0
    assert restored.engine == ""
    assert restored.captured_packets == 0


def test_snapshot_window() -> None:
    sampler = StatsSampler(_probe(FakeProbe().handler), interval_s=5.0, retention_s=3600)
    for index in range(30):
        sampler.record(build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, index * 1000))

    assert len(sampler.snapshot()) == 30
    windowed = sampler.snapshot(10)
    assert len(windowed) == 11
    assert windowed[0].ts_ms == 19_000
    assert windowed[-1].ts_ms == 29_000


def test_snapshot_evicts_by_retention() -> None:
    sampler = StatsSampler(_probe(FakeProbe().handler), interval_s=5.0, retention_s=10)
    for index in range(5):
        sampler.record(build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, index * 10_000))
    assert [item.ts_ms for item in sampler.snapshot()] == [30_000, 40_000]
    assert sampler.last() is not None
    assert sampler.last().ts_ms == 40_000  # type: ignore[union-attr]


def test_parse_window() -> None:
    assert parse_window("30s", retention_s=3600) == 30
    assert parse_window("15m", retention_s=3600) == 900
    assert parse_window("1h", retention_s=7200) == 3600
    assert parse_window("10h", retention_s=3600) == 3600
    assert parse_window(" 15m ", retention_s=3600) == 900


@pytest.mark.parametrize("text", ["", "abc", "0m", "-5m", "1d", "5", "m"])
def test_parse_window_rejects(text: str) -> None:
    with pytest.raises(ValueError):
        parse_window(text, retention_s=3600)


def test_collect_once_records_sample() -> None:
    sampler = StatsSampler(_probe(FakeProbe().handler), interval_s=5.0, retention_s=3600)
    sample = asyncio.run(sampler.collect_once())
    assert sample is not None
    assert sample.captured_packets == 1000
    assert sampler.errors == 0
    assert len(sampler.snapshot()) == 1


def test_collect_once_handles_probe_error() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("probe is down", request=request)

    sampler = StatsSampler(_probe(down), interval_s=5.0, retention_s=3600)
    assert asyncio.run(sampler.collect_once()) is None
    assert sampler.errors == 1
    assert sampler.snapshot() == []


def test_run_loop_stops_on_request() -> None:
    sampler = StatsSampler(_probe(FakeProbe().handler), interval_s=0.01, retention_s=3600)

    async def scenario() -> None:
        task = asyncio.create_task(sampler.run())
        await asyncio.sleep(0.05)
        sampler.request_stop()
        await asyncio.wait_for(task, timeout=2)

    asyncio.run(scenario())
    assert len(sampler.snapshot()) >= 1


def test_sampler_rejects_bad_configuration() -> None:
    probe = _probe(FakeProbe().handler)
    with pytest.raises(ValueError):
        StatsSampler(probe, interval_s=0.0, retention_s=60)
    with pytest.raises(ValueError):
        StatsSampler(probe, interval_s=5.0, retention_s=0)
    with pytest.raises(ValueError):
        StatsSampler(
            probe, interval_s=5.0, retention_s=600, persist_retention_s=60
        )


def test_history_reads_persisted_samples(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "samples.db"))
    store.initialize()
    now_ms = int(time.time() * 1000)
    probe = _probe(FakeProbe().handler)
    first = StatsSampler(
        probe,
        interval_s=5.0,
        retention_s=60,
        persist_retention_s=3600,
        store=store,
    )
    first.record(build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, now_ms - 1000))

    # 新实例（模拟重启）没有内存样本，只能从库里读。
    second = StatsSampler(
        probe,
        interval_s=5.0,
        retention_s=60,
        persist_retention_s=3600,
        store=store,
    )
    page = second.history(60, now_ms=now_ms)
    assert page.source == "sqlite"
    assert [sample.ts_ms for sample in page.samples] == [now_ms - 1000]
    assert page.samples[0].captured_packets == 1000
    # 没超上限就不是抽样：客户端不应以为丢过点。
    assert page.sampled is False
    assert page.stride == 1


def test_history_falls_back_to_memory_on_store_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = StateStore(str(tmp_path / "fallback.db"))
    store.initialize()
    now_ms = int(time.time() * 1000)
    probe = _probe(FakeProbe().handler)
    sampler = StatsSampler(
        probe, interval_s=5.0, retention_s=60, persist_retention_s=3600, store=store
    )
    sampler.record(build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, now_ms - 1000))

    def boom(from_ms: int) -> int:
        raise sqlite3.OperationalError("disk is busy")

    monkeypatch.setattr(store, "count_samples_since", boom)
    page = sampler.history(60, now_ms=now_ms)
    assert page.source == "memory"
    assert len(page.samples) == 1
    assert sampler.persist_errors == 1


# ---- 明确降采样（QA P1：不再 LIMIT 5000 静默截断） ----

def _seed_samples(
    store: StateStore, count: int, *, start_ms: int, step_ms: int = 5000
) -> None:
    """批量落样本：一条连接 + executemany，7d（12 万条）也不会把用例拖慢。"""

    conn = sqlite3.connect(store.path)
    try:
        conn.executemany(
            "INSERT OR REPLACE INTO stats_samples (ts_ms, payload) VALUES (?, ?)",
            (
                (start_ms + index * step_ms, f'{{"ts_ms": {start_ms + index * step_ms}}}')
                for index in range(count)
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _sampler_with_store(
    tmp_path: Path, name: str
) -> tuple[StatsSampler, StateStore]:
    store = StateStore(str(tmp_path / name))
    store.initialize()
    sampler = StatsSampler(
        _probe(FakeProbe().handler),
        interval_s=5.0,
        retention_s=3600,
        persist_retention_s=7 * 24 * 3600,
        store=store,
    )
    return sampler, store


@pytest.mark.parametrize(
    ("window_s", "total"),
    [
        # 24h @5s = 17280 → stride = ceil(17280/5000) = 4
        (24 * 3600, 17280),
        # 7d @5s = 120960 → stride = ceil(120960/5000) = 25
        (7 * 24 * 3600, 120960),
    ],
)
def test_history_downsamples_24h_and_7d_windows(
    tmp_path: Path, window_s: int, total: int
) -> None:
    sampler, store = _sampler_with_store(tmp_path, f"samples-{window_s}.db")
    step_ms = 5000
    now_ms = 1_700_000_000_000
    start_ms = now_ms - (total - 1) * step_ms
    _seed_samples(store, total, start_ms=start_ms, step_ms=step_ms)

    page = sampler.history(window_s, now_ms=now_ms)

    # 有标识的降采样：sampled/stride 说清「抽过样」，且条数有界（不再被 5000 截断）。
    assert page.source == "sqlite"
    assert page.sampled is True
    assert page.stride == -(-total // 5000)
    assert 0 < len(page.samples) <= 5001
    assert len(page.samples) < total
    stamps = [sample.ts_ms for sample in page.samples]
    assert stamps == sorted(stamps)
    # 首尾必须保留：窗口两端不能因为抽样而消失。
    assert stamps[0] == start_ms
    assert stamps[-1] == now_ms
    # 等距：除末条之外，相邻间隔都是 stride * step。末条是为「保留尾部」补上的，
    # 所以它与前一条的间隔可以小于 stride * step。
    body_gaps = {later - earlier for earlier, later in pairwise(stamps[:-1])}
    assert body_gaps <= {page.stride * step_ms}


def test_history_small_window_is_not_marked_sampled(tmp_path: Path) -> None:
    sampler, store = _sampler_with_store(tmp_path, "small.db")
    now_ms = 1_700_000_000_000
    _seed_samples(store, 3, start_ms=now_ms - 2 * 5000)

    page = sampler.history(60, now_ms=now_ms)

    assert page.sampled is False
    assert page.stride == 1
    assert [sample.ts_ms for sample in page.samples] == [
        now_ms - 10_000,
        now_ms - 5000,
        now_ms,
    ]


def test_downsample_keeps_first_and_last() -> None:
    samples = [StatsSample.from_dict({"ts_ms": index * 1000}) for index in range(10)]
    picked = downsample(samples, 4)
    assert [sample.ts_ms for sample in picked] == [0, 4000, 8000, 9000]


def test_stride_for_rounds_up() -> None:
    assert stride_for(5000) == 1
    assert stride_for(5001) == 2
    assert stride_for(17280) == 4
    assert stride_for(120960) == 25
    # 上限可被调用方覆盖（路由/测试用得到）。
    assert stride_for(10, max_samples=3) == 4


def test_history_memory_window_is_downsampled_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """内存回退路径的口径必须与落库路径一致：同样标记 sampled/stride。"""

    monkeypatch.setattr("manger.sampler.MAX_HISTORY_SAMPLES", 3)
    sampler = StatsSampler(_probe(FakeProbe().handler), interval_s=5.0, retention_s=3600)
    now_ms = 1_700_000_000_000
    for index in range(10):
        sampler.record(
            build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, now_ms - (9 - index) * 1000)
        )

    page = sampler.history(3600, now_ms=now_ms)

    assert page.source == "memory"
    assert page.sampled is True
    assert page.stride == 4
    assert [sample.ts_ms for sample in page.samples] == [
        now_ms - 9000,
        now_ms - 5000,
        now_ms - 1000,
        now_ms,
    ]
