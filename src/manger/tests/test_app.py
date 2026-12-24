"""Host 守卫、错误封套、鉴权边界。"""

from __future__ import annotations

from dataclasses import replace

import httpx
from fastapi.testclient import TestClient

from manger.app import create_app
from manger.probe_client import ProbeClient
from manger.settings import Settings
from tests.conftest import API, FakeProbe

PROTECTED = (
    f"{API}/overview",
    f"{API}/stats",
    f"{API}/stats/history",
    f"{API}/engines",
    f"{API}/rules",
    f"{API}/logs",
    f"{API}/system",
    f"{API}/auth/logout",
)


def test_host_guard_blocks_non_loopback(
    settings: Settings, fake_probe: FakeProbe
) -> None:
    strict = replace(settings, allowed_hosts=("127.0.0.1",))
    probe = ProbeClient(
        strict.probe_url, transport=httpx.MockTransport(fake_probe.handler)
    )
    app = create_app(strict, probe=probe)
    with TestClient(app) as client:
        response = client.get(f"{API}/healthz")
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "host_not_allowed"


def test_healthz_is_public(client: TestClient) -> None:
    response = client.get(f"{API}/healthz")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "probe-ui"
    assert payload["phase"] == "P0"


def test_error_envelope_not_found(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/does-not-exist")
    assert response.status_code == 404
    payload = response.json()
    assert set(payload) == {"error"}
    assert payload["error"]["code"] == "not_found"
    assert isinstance(payload["error"]["message"], str)


def test_error_envelope_validation(client: TestClient) -> None:
    response = client.post(f"{API}/auth/login", json={})
    assert response.status_code == 400
    payload = response.json()
    assert payload["error"]["code"] == "invalid_argument"
    assert isinstance(payload["error"]["detail"], list)


def test_error_envelope_method_not_allowed(client: TestClient, csrf: str) -> None:
    response = client.patch(f"{API}/overview")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"


def test_endpoints_require_session(client: TestClient) -> None:
    for path in PROTECTED:
        response = client.get(path)
        assert response.status_code in {401, 405}, path
        if response.status_code == 401:
            assert response.json()["error"]["code"] == "unauthenticated", path
