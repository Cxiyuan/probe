"""日志读取：参数校验、级别过滤、journald 不可用降级。"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from manger.journal import JournalUnavailable, LogEntry
from tests.conftest import API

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
