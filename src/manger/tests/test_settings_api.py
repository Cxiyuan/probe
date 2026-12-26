"""设置页：只读参数、能力矩阵、管理口令修改与会话轮换。"""

from __future__ import annotations

import sqlite3

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger.routes.deps import state_of
from manger.security import verify_password
from tests.conftest import ADMIN_PASSWORD, API, CSRF_HEADER

NEW_PASSWORD = "brand-new-passphrase"

BLOCKED_CAPABILITIES = ("pcap_diagnostics",)
# 配置写路径由 root helper v2 支持：能力表里 available=true 并给出 BFF 路径。
HELPER_CAPABILITIES = {
    "edit_config": "/api/ui/v1/config/draft",
    "apply_config": "/api/ui/v1/config/apply",
    "restart_probe": "/api/ui/v1/system/restart",
}


def test_settings_shape(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/settings")
    assert response.status_code == 200
    payload = response.json()
    assert set(payload) == {
        "generated_at_ms",
        "bff",
        "probe",
        "security",
        "sampler",
        "logs",
        "capabilities",
    }
    assert payload["bff"]["phase"] == "P0"
    assert payload["bff"]["host"] == "127.0.0.1"
    assert payload["probe"]["base_url"] == "http://127.0.0.1:8787"
    assert payload["probe"]["api_scope"] == "loopback-only"
    assert payload["security"]["password_initialized"] is True
    assert payload["security"]["active_sessions"] == 1
    assert payload["security"]["min_password_len"] == 8
    assert payload["sampler"]["enabled"] is False
    assert payload["logs"]["limit_max"] == 500
    # SSE 并发名额：上限来自配置，活动数是当前在跟的流（空闲时为 0）。
    assert payload["logs"]["stream_max"] == 4
    assert payload["logs"]["active_streams"] == 0


def test_settings_capability_matrix(client: TestClient, csrf: str) -> None:
    capabilities = client.get(f"{API}/settings").json()["capabilities"]
    by_id = {item["id"]: item for item in capabilities}
    assert by_id["change_password"]["available"] is True
    assert by_id["change_password"]["path"] == "/api/ui/v1/settings/password"
    assert by_id["view_config"]["available"] is True
    assert by_id["view_config"]["path"] == "/api/ui/v1/config"
    assert by_id["engine_check"]["available"] is True
    assert by_id["engine_check"]["path"] == "/api/ui/v1/engines/zeek/check"
    # 审计查询（T-43）：BFF 侧写操作留痕，helper 侧仍看 journald。
    assert by_id["audit"]["available"] is True
    assert by_id["audit"]["path"] == "/api/ui/v1/audit"
    assert by_id["audit"]["requires"] is None
    # 版本清单（T-41 的 BFF 侧）：BFF/probe/helper 三方版本，任一侧不可用也 200。
    assert by_id["version"]["available"] is True
    assert by_id["version"]["path"] == "/api/ui/v1/version"
    assert by_id["version"]["requires"] is None
    # 升级依赖 release artifact 与 helper 的 upgrade.probe 开关（T-41），暂不开放。
    assert by_id["upgrade"]["available"] is False
    assert by_id["upgrade"]["path"] is None
    assert by_id["upgrade"]["requires"] == (
        "release artifacts + helper upgrade.probe (T-41)"
    )
    for capability, path in HELPER_CAPABILITIES.items():
        assert by_id[capability]["available"] is True
        assert by_id[capability]["path"] == path
        assert by_id[capability]["requires"] is None
    for blocked in BLOCKED_CAPABILITIES:
        assert by_id[blocked]["available"] is False
        assert by_id[blocked]["path"] is None
        assert by_id[blocked]["requires"]


def test_settings_has_no_secrets(client: TestClient, csrf: str) -> None:
    text = client.get(f"{API}/settings").text
    assert ADMIN_PASSWORD not in text
    assert "scrypt$" not in text
    assert "password_hash" not in text


def test_change_password_requires_csrf(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/settings/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_invalid"


def test_change_password_wrong_current(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/settings/password",
        json={"current_password": "not-my-password", "new_password": NEW_PASSWORD},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_password"
    assert client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD}).status_code == 200


def test_change_password_is_throttled(client: TestClient, csrf: str) -> None:
    for _ in range(5):
        response = client.post(
            f"{API}/settings/password",
            json={"current_password": "not-my-password", "new_password": NEW_PASSWORD},
            headers={CSRF_HEADER: csrf},
        )
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_password"
    blocked = client.post(
        f"{API}/settings/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": NEW_PASSWORD},
        headers={CSRF_HEADER: csrf},
    )
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "too_many_attempts"
    assert blocked.headers["retry-after"].isdigit()
    # 被限速时不能把口令改掉。
    assert client.post(f"{API}/auth/login", json={"password": NEW_PASSWORD}).status_code == 401


def test_change_password_weak(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/settings/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": "short"},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "weak_password"


def test_change_password_same_as_current(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/settings/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": ADMIN_PASSWORD},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_argument"


def test_change_password_rotates_sessions(client: TestClient, csrf: str) -> None:
    old_csrf = csrf
    response = client.post(
        f"{API}/settings/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": NEW_PASSWORD},
        headers={CSRF_HEADER: old_csrf},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["authenticated"] is True
    assert payload["sessions_revoked"] == 1
    new_csrf = payload["csrf_token"]
    assert new_csrf != old_csrf

    stale = client.post(
        f"{API}/rules/delete", json={"ids": [1]}, headers={CSRF_HEADER: old_csrf}
    )
    assert stale.status_code == 403

    fresh = client.post(
        f"{API}/rules/delete", json={"ids": [1]}, headers={CSRF_HEADER: new_csrf}
    )
    assert fresh.status_code == 200

    assert client.post(f"{API}/auth/login", json={"password": NEW_PASSWORD}).status_code == 200
    assert client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD}).status_code == 401


# ---- QA P1：改口令与清会话必须原子 ----


def test_change_password_failure_keeps_old_credentials(
    app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """失败注入：单事务写入炸了 → 500，且**不得**宣称成功、不换口令、不吊销会话。"""

    state = state_of(app)

    def boom(encoded: str) -> int:
        raise sqlite3.OperationalError("disk is busy")

    monkeypatch.setattr(state.store, "rotate_password", boom)

    with TestClient(app, raise_server_exceptions=False) as client:
        login = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
        assert login.status_code == 200, login.text
        csrf = login.json()["csrf_token"]
        sessions_before = state.store.count_sessions()

        response = client.post(
            f"{API}/settings/password",
            json={"current_password": ADMIN_PASSWORD, "new_password": NEW_PASSWORD},
            headers={CSRF_HEADER: csrf},
        )
        assert response.status_code == 500
        assert response.json()["error"]["code"] == "internal_error"
        # 没有下发新会话 Cookie，也没有 sessions_revoked 字段。
        assert "sessions_revoked" not in response.json()
        assert state.store.count_sessions() == sessions_before

    # 口令没变：旧口令仍能登录，新口令不能。
    assert state.store.password_hash() is not None
    assert verify_password(ADMIN_PASSWORD, state.store.password_hash() or "") is True
    assert verify_password(NEW_PASSWORD, state.store.password_hash() or "") is False


def test_change_password_response_is_a_named_model(client: TestClient, app: FastAPI) -> None:
    """QA P2：端点已挂 response_model，OpenAPI 不再是对号入座的自由 dict。"""

    schema = app.openapi()["paths"][f"{API}/settings/password"]["post"]["responses"]["200"]
    content = schema["content"]["application/json"]["schema"]
    assert content["$ref"].endswith("/ChangePasswordResponse")
    model = app.openapi()["components"]["schemas"]["ChangePasswordResponse"]
    assert {"authenticated", "username", "csrf_token", "expires_at", "phase"} <= set(
        model["properties"]
    )
    assert model["properties"]["sessions_revoked"]["type"] == "integer"
