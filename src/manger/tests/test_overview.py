"""概览聚合、状态透传、采样历史。"""

from __future__ import annotations

import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger.routes.deps import state_of
from manger.sampler import build_sample
from tests.conftest import API, ENGINES_PAYLOAD, STATS_PAYLOAD, FakeProbe


def test_overview_healthy(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/overview")
    assert response.status_code == 200
    payload = response.json()

    probe = payload["probe"]
    assert probe["available"] is True
    assert probe["error"] is None
    assert probe["health"]["version"] == "v1.1.2"
    assert probe["health"]["contract"] == "contract-v1.4.0"
    assert probe["engines"]["engines"][0]["state"] == "available"
    assert probe["stats"]["captured"]["packets"] == 1000

    assert payload["bff"]["phase"] == "P0"
    assert payload["bff"]["version"]
    assert payload["bff"]["uptime_s"] >= 0
    assert payload["sampler"]["samples"] == 0
    assert "system" in payload


def test_overview_probe_down(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    fake_probe.down = True
    response = client.get(f"{API}/overview")
    assert response.status_code == 200
    payload = response.json()
    assert payload["probe"]["available"] is False
    assert payload["probe"]["health"] is None
    assert payload["probe"]["stats"] is None
    assert payload["probe"]["error"]["code"] == "probe_unreachable"


def test_stats_passthrough_shape(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/stats")
    assert response.status_code == 200
    assert response.json() == STATS_PAYLOAD


def test_engines_passthrough_shape(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/engines")
    assert response.status_code == 200
    assert response.json() == ENGINES_PAYLOAD


def test_stats_probe_down(client: TestClient, csrf: str, fake_probe: FakeProbe) -> None:
    fake_probe.down = True
    response = client.get(f"{API}/stats")
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "probe_unreachable"


def test_history_window(client: TestClient, app: FastAPI, csrf: str) -> None:
    sampler = state_of(app).sampler
    now_ms = int(time.time() * 1000)
    for index in range(5):
        sampler.record(
            build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, now_ms - (4 - index) * 1000)
        )

    response = client.get(f"{API}/stats/history", params={"window": "15m"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["window_s"] == 900
    assert payload["source"] == "sqlite"
    assert payload["count"] == 5
    stamps = [sample["ts_ms"] for sample in payload["samples"]]
    assert stamps == sorted(stamps)
    assert payload["samples"][0]["captured_packets"] == 1000
    assert payload["samples"][0]["engine_state"] == "available"


def test_history_default_window(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/stats/history")
    assert response.status_code == 200
    assert response.json()["window_s"] == 900


def test_history_invalid_window(client: TestClient, csrf: str) -> None:
    for window in ("abc", "0m", "-5m", "1d", ""):
        response = client.get(f"{API}/stats/history", params={"window": window})
        assert response.status_code == 400, window
        assert response.json()["error"]["code"] == "invalid_window", window


def test_history_clamps_to_retention(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/stats/history", params={"window": "30h"})
    assert response.status_code == 200
    assert response.json()["window_s"] == 86400
    assert response.json()["retention_s"] == 86400


def test_overview_serves_cache_when_nothing_new(
    client: TestClient, app: FastAPI, fake_probe: FakeProbe, csrf: str
) -> None:
    now_ms = int(time.time() * 1000)
    state = state_of(app)
    state.sampler.record(build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, now_ms))

    first = client.get(f"{API}/overview")
    assert first.status_code == 200
    assert first.json()["cached"] is False
    calls = len(fake_probe.requests)

    second = client.get(
        f"{API}/overview", params={"since_ms": first.json()["generated_at_ms"]}
    )
    assert second.status_code == 200
    payload = second.json()
    assert payload["cached"] is True
    assert payload["generated_at_ms"] == first.json()["generated_at_ms"]
    # 命中缓存时不能再敲 probe。
    assert len(fake_probe.requests) == calls


@pytest.mark.parametrize(
    ("value", "code"),
    (("-1", "invalid_since"), ("abc", "invalid_argument")),
)
def test_overview_bad_since_ms(
    client: TestClient, csrf: str, value: str, code: str
) -> None:
    response = client.get(f"{API}/overview", params={"since_ms": value})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == code
