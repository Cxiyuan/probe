"""版本清单端点（``GET /api/ui/v1/version``，W25 / T-41 的 BFF 侧）。

口径：probe 的 ``/api/v1/health`` 与 helper 的 ``version`` 动作并行取；**任何一方失败都
仍是 200**——``probe.reachable`` / ``helper.available`` 表达降级，各自带 ``error``。
版本页不能因为对端掉线整页 5xx（AC-94）。connector 的版本 probe/helper 都还没暴露，
固定 ``null`` + ``reason``。
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger import CONTRACT, PHASE, __version__
from manger.app import create_app
from manger.probe_client import ProbeClient
from manger.settings import Settings
from tests.conftest import ADMIN_PASSWORD, API, FakeProbe
from tests.fake_helper import FakeHelper
from tests.test_openapi_models import _json_schema, _resolve


def build_app(
    settings: Settings,
    fake_probe: FakeProbe,
    *,
    helper_socket: str,
    helper_timeout_s: float = 10.0,
) -> FastAPI:
    probe = ProbeClient(
        settings.probe_url, transport=httpx.MockTransport(fake_probe.handler)
    )
    return create_app(
        replace(
            settings,
            helper_socket=helper_socket,
            helper_timeout_s=helper_timeout_s,
        ),
        probe=probe,
    )


def login(client: TestClient) -> str:
    response = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 200, response.text
    token = response.json()["csrf_token"]
    assert isinstance(token, str)
    return token


@pytest.fixture()
def version_app(
    settings: Settings, fake_probe: FakeProbe, fake_helper: FakeHelper
) -> FastAPI:
    return build_app(settings, fake_probe, helper_socket=fake_helper.path)


@pytest.fixture()
def version_client(version_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(version_app) as client:
        yield client


@pytest.fixture()
def version_csrf(version_client: TestClient) -> str:
    return login(version_client)


def test_version_requires_session(
    settings: Settings, fake_probe: FakeProbe, fake_helper: FakeHelper
) -> None:
    app = build_app(settings, fake_probe, helper_socket=fake_helper.path)
    with TestClient(app) as client:
        response = client.get(f"{API}/version")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_version_reports_bff_probe_and_helper(
    version_client: TestClient, version_csrf: str, fake_helper: FakeHelper
) -> None:
    response = version_client.get(f"{API}/version")
    assert response.status_code == 200
    payload = response.json()
    assert set(payload) == {"bff", "probe", "helper", "connector"}
    assert payload["bff"] == {
        "version": __version__,
        "phase": PHASE,
        "contract": CONTRACT,
    }
    # probe 段来自 health（v1.5.0 fixture），只取版本/契约，不透传整份 health。
    assert payload["probe"] == {
        "reachable": True,
        "version": "v1.1.2",
        "contract": "contract-v1.5.0",
        "error": None,
    }
    # helper 段来自 helper 的 version 动作（helper_version → version）。
    assert payload["helper"] == {
        "available": True,
        "version": "0.1.0",
        "probe_version": "probe 0.2.1 (contract-v1.5.0)",
        "upgrade_enabled": False,
        "error": None,
    }
    assert payload["connector"] == {
        "version": None,
        "reason": "not exposed by probe/helper yet",
    }
    # 动作是白名单里的 version，且不带参数。
    assert fake_helper.params_of("version") == [{}]


def test_version_probe_down_is_200(
    version_client: TestClient, version_csrf: str, fake_probe: FakeProbe
) -> None:
    fake_probe.down = True
    response = version_client.get(f"{API}/version")
    assert response.status_code == 200
    payload = response.json()
    assert payload["probe"]["reachable"] is False
    assert payload["probe"]["version"] is None
    assert payload["probe"]["contract"] is None
    assert set(payload["probe"]["error"]) == {"code", "message"}
    assert payload["probe"]["error"]["code"] == "probe_unreachable"
    # 一侧掉线不连坐：helper 仍然照常上报。
    assert payload["helper"]["available"] is True


def test_version_helper_unavailable_is_200(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    app = build_app(
        settings, fake_probe, helper_socket=str(tmp_path / "no-helper.sock")
    )
    with TestClient(app) as client:
        login(client)
        response = client.get(f"{API}/version")
    assert response.status_code == 200
    helper = response.json()["helper"]
    assert helper["available"] is False
    assert helper["version"] is None
    assert helper["probe_version"] is None
    assert helper["upgrade_enabled"] is None
    assert helper["error"]["code"] == "helper_unavailable"
    assert "not available" in helper["error"]["message"]


def test_version_both_sides_down_is_200(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    fake_probe.down = True
    app = build_app(
        settings, fake_probe, helper_socket=str(tmp_path / "no-helper.sock")
    )
    with TestClient(app) as client:
        login(client)
        response = client.get(f"{API}/version")
    assert response.status_code == 200
    payload = response.json()
    assert payload["probe"]["error"]["code"] == "probe_unreachable"
    assert payload["helper"]["error"]["code"] == "helper_unavailable"


def test_version_helper_error_is_200(
    version_client: TestClient, version_csrf: str, fake_helper: FakeHelper
) -> None:
    fake_helper.errors["version"] = ("unsupported", "action version is not implemented")
    response = version_client.get(f"{API}/version")
    assert response.status_code == 200
    helper = response.json()["helper"]
    assert helper["available"] is False
    assert helper["error"] == {
        "code": "unsupported",
        "message": "action version is not implemented",
    }


def test_version_helper_protocol_error_is_200(
    version_client: TestClient, version_csrf: str, fake_helper: FakeHelper
) -> None:
    fake_helper.raw_response = b"not a json frame\n"
    response = version_client.get(f"{API}/version")
    assert response.status_code == 200
    helper = response.json()["helper"]
    assert helper["available"] is False
    assert helper["error"]["code"] == "helper_error"
    assert "invalid helper response" in helper["error"]["message"]


def test_version_helper_missing_version_field_is_degraded(
    version_client: TestClient, version_csrf: str, fake_helper: FakeHelper
) -> None:
    # ok=true 但没有 helper_version：不能编一个版本号，按协议形状问题降级。
    fake_helper.results["version"] = {"helper_version": "", "probe_version": None}
    response = version_client.get(f"{API}/version")
    assert response.status_code == 200
    helper = response.json()["helper"]
    assert helper["available"] is False
    assert helper["error"]["code"] == "helper_error"
    assert "no helper_version" in helper["error"]["message"]


def test_version_probe_version_can_be_missing_with_helper_available(
    version_client: TestClient, version_csrf: str, fake_helper: FakeHelper
) -> None:
    """``probe --version`` 失败时 helper 仍然可用：``probe_version=null`` 不是降级。"""

    fake_helper.results["version"] = {
        "helper_version": "0.1.0",
        "probe_bin": "/usr/local/bin/probe",
        "probe_version": None,
        "probe_error": {"code": "upstream_failed", "message": "probe --version exited 127"},
        "socket": "/run/probe-helper.sock",
        "actions": ["version"],
        "upgrade_enabled": True,
    }
    response = version_client.get(f"{API}/version")
    assert response.status_code == 200
    helper = response.json()["helper"]
    assert helper["available"] is True
    assert helper["version"] == "0.1.0"
    assert helper["probe_version"] is None
    assert helper["upgrade_enabled"] is True
    assert helper["error"] is None


def test_version_helper_timeout_is_200(
    settings: Settings, fake_probe: FakeProbe, fake_helper: FakeHelper
) -> None:
    fake_helper.delay_s = 0.6
    app = build_app(
        settings,
        fake_probe,
        helper_socket=fake_helper.path,
        helper_timeout_s=0.15,
    )
    with TestClient(app) as client:
        login(client)
        started = time.monotonic()
        response = client.get(f"{API}/version")
        elapsed = time.monotonic() - started
    assert response.status_code == 200
    helper = response.json()["helper"]
    assert helper["error"]["code"] == "helper_timeout"
    assert elapsed < 3  # 用配置的 0.15s，而不是默认 10s


def test_version_openapi_exposes_named_models(version_app: FastAPI) -> None:
    document = version_app.openapi()
    name, model = _resolve(
        document, _json_schema(document, "get", f"{API}/version")
    )
    assert name == "VersionResponse"
    properties = model["properties"]
    assert set(properties) == {"bff", "probe", "helper", "connector"}
    assert "additionalProperties" not in model

    expected = {
        "bff": ("VersionBff", {"version", "phase", "contract"}),
        "probe": ("VersionProbe", {"reachable", "version", "contract", "error"}),
        "helper": (
            "VersionHelper",
            {"available", "version", "probe_version", "upgrade_enabled", "error"},
        ),
        "connector": ("VersionConnector", {"version", "reason"}),
    }
    for field, (expected_name, fields) in expected.items():
        nested_name, nested = _resolve(document, properties[field])
        assert nested_name == expected_name, f"version.{field} -> {nested_name}"
        assert set(nested["properties"]) == fields, nested_name
        assert "additionalProperties" not in nested, nested_name


def test_version_is_not_audited(version_client: TestClient, version_csrf: str) -> None:
    """GET 不落审计（AC-93 的口径），版本查询也不应制造审计噪声。"""

    version_client.get(f"{API}/version")
    events = version_client.get(f"{API}/audit").json()["events"]
    assert all(event["method"] != "GET" for event in events)
    assert all(event["path"] != f"{API}/version" for event in events)


def test_version_does_not_leak_probe_token_or_health(
    version_client: TestClient, version_csrf: str
) -> None:
    """版本页只暴露版本/契约：health 的计数与配置 token 都不该出现在响应里。"""

    text = version_client.get(f"{API}/version").text
    assert "<redacted>" not in text
    assert "captured" not in text
    assert "modules" not in text
