"""日志：参数校验、级别过滤、journald 不可用降级；流式端点（SSE）。"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from manger.journal import JournalUnavailable, LogEntry
from tests.conftest import API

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
