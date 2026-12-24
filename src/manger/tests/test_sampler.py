"""采样器：报文抽取、窗口/保留期、故障不退出。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import httpx
import pytest

from manger.probe_client import ProbeClient
from manger.sampler import StatsSampler, build_sample, parse_window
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
