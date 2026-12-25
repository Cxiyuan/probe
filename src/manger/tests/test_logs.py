"""日志：参数校验、级别过滤、journald 不可用降级；流式端点（SSE）。"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator
from dataclasses import replace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger.app import create_app
from manger.journal import JournalUnavailable, LogEntry
from manger.probe_client import ProbeClient
from manger.routes.deps import state_of
from manger.routes.logs import acquire_stream_slot, release_stream_slot
from manger.settings import Settings
from tests.conftest import ADMIN_PASSWORD, API, FakeProbe

SSE_FRAME = 'data: {"ts":"t0","level":"info","unit":"probe.service","message":"hi"}\n\n'

ENTRIES: list[LogEntry] = [
    LogEntry(ts=f"2024-01-01T00:00:0{index}Z", level="info", unit="probe.service", message=f"m{index}")
    for index in range(5)
]


def _patch(
    monkeypatch: pytest.MonkeyPatch,
    entries: list[LogEntry],
    captured: dict[str, object],
) -> None:
    def fake_read(
        unit: str,
        limit: int,
        *,
        since: str | None = None,
        min_rank: int | None = None,
        runner: object = None,
    ) -> list[LogEntry]:
        captured["unit"] = unit
        captured["limit"] = limit
        captured["since"] = since
        captured["min_rank"] = min_rank
        return entries[:limit]

    monkeypatch.setattr("manger.routes.logs.read_journal", fake_read)


def test_logs_limit(
    client: TestClient, csrf: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, object] = {}
    _patch(monkeypatch, ENTRIES, captured)

    response = client.get(f"{API}/logs", params={"limit": 3, "since": "15m"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["unit"] == "probe.service"
    assert payload["source"] == "journald"
    assert payload["count"] == 3
    assert [entry["message"] for entry in payload["entries"]] == ["m0", "m1", "m2"]
    assert captured["limit"] == 3
    assert captured["since"] == "15m"
    assert captured["min_rank"] is None


def test_logs_level_filter(
    client: TestClient, csrf: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, object] = {}
    _patch(monkeypatch, ENTRIES, captured)

    response = client.get(f"{API}/logs", params={"level": "warning"})
    assert response.status_code == 200
    assert captured["min_rank"] == 4


def test_logs_query_filter(
    client: TestClient, csrf: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, object] = {}
    entries = [
        LogEntry(ts="t0", level="info", unit="probe.service", message="startup complete"),
        LogEntry(ts="t1", level="warning", unit="probe.service", message="ENGINE start"),
        LogEntry(ts="t2", level="info", unit="probe.service", message="nothing here"),
    ]
    _patch(monkeypatch, entries, captured)

    response = client.get(f"{API}/logs", params={"q": "START"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["q"] == "start"
    assert [entry["message"] for entry in payload["entries"]] == [
        "startup complete",
        "ENGINE start",
    ]


def test_logs_query_matches_unit(
    client: TestClient, csrf: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, object] = {}
    _patch(monkeypatch, ENTRIES, captured)

    response = client.get(f"{API}/logs", params={"q": "probe.ser"})
    assert response.status_code == 200
    assert response.json()["count"] == len(ENTRIES)


def test_logs_bad_query(client: TestClient, csrf: str) -> None:
    for q in ("", "   ", "x" * 129):
        response = client.get(f"{API}/logs", params={"q": q})
        assert response.status_code == 400, q
        assert response.json()["error"]["code"] == "invalid_argument", q


def test_logs_unavailable(
    client: TestClient, csrf: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*args: object, **kwargs: object) -> list[LogEntry]:
        raise JournalUnavailable("journalctl is not installed")

    monkeypatch.setattr("manger.routes.logs.read_journal", boom)

    response = client.get(f"{API}/logs")
    assert response.status_code == 503
    payload = response.json()
    assert payload["error"]["code"] == "logs_unavailable"
    assert "journalctl" in payload["error"]["message"]


def test_logs_bad_params(client: TestClient, csrf: str) -> None:
    cases = (
        ({"limit": 0}, "invalid_limit"),
        ({"limit": 501}, "invalid_limit"),
        ({"limit": "abc"}, "invalid_argument"),
        ({"since": "nonsense"}, "invalid_since"),
        ({"level": "verbose"}, "invalid_argument"),
    )
    for params, code in cases:
        response = client.get(f"{API}/logs", params=params)
        assert response.status_code == 400, params
        assert response.json()["error"]["code"] == code, params


class FakeStream:
    """替身：不启动 journalctl，只回放准备好的 SSE 帧。"""

    def __init__(self, frames: list[str]) -> None:
        self.queued = frames
        self.disconnect_checks = 0

    async def frames(self, *, is_disconnected: Any = None) -> AsyncIterator[str]:
        for frame in self.queued:
            if is_disconnected is not None:
                # 路由必须把 request.is_disconnected 接进来（真实实现靠它及时收尾）。
                self.disconnect_checks += 1
                await is_disconnected()
            yield frame


def patch_stream(
    monkeypatch: pytest.MonkeyPatch,
    stream: FakeStream,
    captured: dict[str, Any] | None = None,
) -> None:
    async def fake_start(
        unit: str,
        *,
        lines: int,
        since: str | None = None,
        min_rank: int | None = None,
        needle: str = "",
        heartbeat_s: float | None = None,
        spawn: Any = None,
    ) -> FakeStream:
        if captured is not None:
            captured.update(
                unit=unit, lines=lines, since=since, min_rank=min_rank, needle=needle
            )
        return stream

    monkeypatch.setattr("manger.routes.logs.start_journal_stream", fake_start)


def test_logs_stream_requires_session(client: TestClient) -> None:
    response = client.get(f"{API}/logs/stream")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_logs_stream_bad_params(client: TestClient, csrf: str) -> None:
    cases = (
        ({"lines": 0}, "invalid_limit"),
        ({"lines": 501}, "invalid_limit"),
        ({"lines": "abc"}, "invalid_argument"),
        ({"level": "verbose"}, "invalid_argument"),
        ({"since": "nonsense"}, "invalid_since"),
        ({"q": ""}, "invalid_argument"),
        ({"q": "   "}, "invalid_argument"),
        ({"q": "x" * 129}, "invalid_argument"),
    )
    for params, code in cases:
        response = client.get(f"{API}/logs/stream", params=params)
        assert response.status_code == 400, params
        assert response.json()["error"]["code"] == code, params


def test_logs_stream_returns_sse(
    client: TestClient, csrf: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    stream = FakeStream([SSE_FRAME])
    captured: dict[str, Any] = {}
    patch_stream(monkeypatch, stream, captured)

    with client.stream(
        "GET",
        f"{API}/logs/stream",
        params={"lines": 3, "level": "warning", "q": "HI", "since": "15m"},
    ) as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        assert response.headers["cache-control"] == "no-cache"
        assert response.headers["x-accel-buffering"] == "no"
        # httpx 的流式响应必须先 read() 才能取正文（content/text 不会自动读）。
        body = response.read().decode("utf-8")

    assert body == SSE_FRAME
    assert stream.disconnect_checks == 1
    # 校验与过滤口径必须与 GET /logs 一致：level→min_rank、q→小写子串。
    assert captured == {
        "unit": "probe.service",
        "lines": 3,
        "since": "15m",
        "min_rank": 4,
        "needle": "hi",
    }


def test_logs_stream_unavailable(
    client: TestClient, csrf: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(*args: Any, **kwargs: Any) -> FakeStream:
        raise JournalUnavailable("journalctl is not installed")

    monkeypatch.setattr("manger.routes.logs.start_journal_stream", boom)

    # 降级发生在开始流之前：必须仍是普通 JSON 503，而不是 200 + 流里报错。
    response = client.get(f"{API}/logs/stream")
    assert response.status_code == 503
    payload = response.json()
    assert payload["error"]["code"] == "logs_unavailable"
    assert "journalctl" in payload["error"]["message"]


class BlockingStart:
    """流启动点替身：把请求按在“启动 journalctl”这一步，直到测试放行。

    第一个请求停在这里时名额已被占住（acquire 之后、返回响应之前），第二个请求才能
    真正撞上并发上限。用 ``threading.Event`` + sleep 轮询跨线程放行：TestClient 的请求
    跑在另一个线程的事件循环里，``asyncio.Event`` 不能跨线程 set。
    """

    def __init__(self) -> None:
        self.started = threading.Event()
        self.released = threading.Event()
        self.starts = 0


def patch_blocking_start(monkeypatch: pytest.MonkeyPatch, gate: BlockingStart) -> None:
    async def fake_start(
        unit: str,
        *,
        lines: int,
        since: str | None = None,
        min_rank: int | None = None,
        needle: str = "",
        heartbeat_s: float | None = None,
        spawn: Any = None,
    ) -> FakeStream:
        gate.starts += 1
        gate.started.set()
        while not gate.released.is_set():
            await asyncio.sleep(0.01)
        return FakeStream([SSE_FRAME])

    monkeypatch.setattr("manger.routes.logs.start_journal_stream", fake_start)


def limited_app(settings: Settings, fake_probe: FakeProbe) -> FastAPI:
    """并发上限设为 1 的应用：只差一个请求就能把 429 逼出来。"""

    probe = ProbeClient(
        settings.probe_url, transport=httpx.MockTransport(fake_probe.handler)
    )
    return create_app(replace(settings, log_stream_max=1), probe=probe)


def login(client: TestClient) -> None:
    response = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 200, response.text


def test_logs_stream_rejects_when_slot_taken(
    settings: Settings, fake_probe: FakeProbe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """上限=1 时：一个流在跑 → 第二个 429；第一个结束后名额回来 → 又能开流。"""

    app = limited_app(settings, fake_probe)
    state = state_of(app)
    gate = BlockingStart()
    patch_blocking_start(monkeypatch, gate)

    with TestClient(app) as client:
        login(client)
        held: dict[str, Any] = {}

        def hold_first_stream() -> None:
            held["response"] = client.get(f"{API}/logs/stream")

        first = threading.Thread(target=hold_first_stream, name="first-sse-stream")
        first.start()
        try:
            assert gate.started.wait(10), "first stream never reached the spawn point"
            assert state.log_streams_active == 1

            blocked = client.get(f"{API}/logs/stream")
            assert blocked.status_code == 429
            error = blocked.json()["error"]
            assert error["code"] == "too_many_streams"
            # message 必须写清上限与当前活动数，UI 才解释得清为什么被拒。
            assert "max 1" in error["message"]
            assert "active 1" in error["message"]
            # 被拒的请求没有启动 journalctl：启动次数仍是 1。
            assert gate.starts == 1
            assert state.log_streams_active == 1
            # /settings 能直接看到当前占用，UI 不用猜。
            assert client.get(f"{API}/settings").json()["logs"]["active_streams"] == 1
        finally:
            gate.released.set()
            first.join(10)

        assert not first.is_alive()
        assert held["response"].status_code == 200
        # 第一个流结束后名额归还：不是永久 429。
        assert state.log_streams_active == 0
        again = client.get(f"{API}/logs/stream")
        assert again.status_code == 200
        assert state.log_streams_active == 0


def test_logs_stream_start_failure_releases_slot(
    client: TestClient, csrf: str, monkeypatch: pytest.MonkeyPatch, app: FastAPI
) -> None:
    """503 发生在拿到名额之后：每次都归还，不能把名额耗光。"""

    state = state_of(app)

    async def boom(*args: Any, **kwargs: Any) -> FakeStream:
        raise JournalUnavailable("journalctl is not installed")

    monkeypatch.setattr("manger.routes.logs.start_journal_stream", boom)

    # 泄漏的话第 max+1 次就会变成 429，而不是稳定的 503。
    for _ in range(state.settings.log_stream_max + 1):
        response = client.get(f"{API}/logs/stream")
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "logs_unavailable"
    assert state.log_streams_active == 0
    assert not state.log_stream_semaphore.locked()

    # 名额确实回来了：换成能起来的假流后照常开流。
    patch_stream(monkeypatch, FakeStream([SSE_FRAME]))
    assert client.get(f"{API}/logs/stream").status_code == 200


def test_logs_stream_unexpected_start_error_releases_slot(
    settings: Settings, fake_probe: FakeProbe, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = limited_app(settings, fake_probe)
    state = state_of(app)

    async def boom(*args: Any, **kwargs: Any) -> FakeStream:
        raise RuntimeError("kaboom")

    monkeypatch.setattr("manger.routes.logs.start_journal_stream", boom)

    with TestClient(app, raise_server_exceptions=False) as client:
        login(client)
        response = client.get(f"{API}/logs/stream")
        assert response.status_code == 500
        assert response.json()["error"]["code"] == "internal_error"
        assert state.log_streams_active == 0
        assert not state.log_stream_semaphore.locked()


def test_stream_slot_helpers_guard_double_release(app: FastAPI) -> None:
    """名额计数：满了就拿不到，释放后回满；重复释放不会把上限“还”大。"""

    state = state_of(app)
    limit = state.settings.log_stream_max

    async def take_all() -> list[bool]:
        return [await acquire_stream_slot(state) for _ in range(limit + 1)]

    assert asyncio.run(take_all()) == [True] * limit + [False]
    assert state.log_streams_active == limit
    assert state.log_stream_semaphore.locked()

    for _ in range(limit):
        release_stream_slot(state)
    assert state.log_streams_active == 0

    # 多余的 release 是 no-op：再拿一遍仍只能拿 limit 个。
    release_stream_slot(state)
    assert state.log_streams_active == 0
    assert asyncio.run(take_all()) == [True] * limit + [False]
