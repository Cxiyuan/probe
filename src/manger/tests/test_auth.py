"""认证与会话：登录、限速、CSRF、bootstrap、会话过期。"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger.app import create_app
from manger.probe_client import ProbeClient
from manger.routes.deps import state_of
from manger.settings import Settings
from tests.conftest import ADMIN_PASSWORD, API, CSRF_HEADER, FakeProbe

TEST_HOSTS = ("127.0.0.1", "localhost", "::1", "testserver")


def _make_client(tmp_path: Path) -> tuple[FastAPI, TestClient]:
    settings = Settings(
        db_path=str(tmp_path / "auth.db"),
        enable_sampler=False,
        min_password_len=8,
        allowed_hosts=TEST_HOSTS,
    )
    probe = ProbeClient(settings.probe_url, transport=httpx.MockTransport(FakeProbe().handler))
    application = create_app(settings, probe=probe)
    return application, TestClient(application)


def test_login_success(client: TestClient) -> None:
    response = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 200
    payload = response.json()
    assert payload["authenticated"] is True
    assert payload["username"] == "admin"
    assert isinstance(payload["csrf_token"], str)
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie


def test_login_wrong_password(client: TestClient) -> None:
    response = client.post(f"{API}/auth/login", json={"password": "wrong-password"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_login_throttle(client: TestClient) -> None:
    for _ in range(5):
        assert client.post(f"{API}/auth/login", json={"password": "nope"}).status_code == 401
    response = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 429
    assert response.json()["error"]["code"] == "too_many_attempts"
    assert response.headers["retry-after"].isdigit()


def test_login_throttle_survives_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MANGER_ADMIN_PASSWORD", ADMIN_PASSWORD)
    settings = Settings(
        db_path=str(tmp_path / "restart.db"),
        enable_sampler=False,
        min_password_len=8,
        allowed_hosts=TEST_HOSTS,
    )

    def new_app() -> FastAPI:
        probe = ProbeClient(
            settings.probe_url, transport=httpx.MockTransport(FakeProbe().handler)
        )
        return create_app(settings, probe=probe)

    with TestClient(new_app()) as client:
        for _ in range(5):
            assert (
                client.post(f"{API}/auth/login", json={"password": "nope"}).status_code
                == 401
            )

    # 重启后失败记录仍在滑窗内，直接 429。
    with TestClient(new_app()) as client:
        response = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 429
    assert response.json()["error"]["code"] == "too_many_attempts"


def test_successful_login_clears_persisted_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MANGER_ADMIN_PASSWORD", ADMIN_PASSWORD)
    settings = Settings(
        db_path=str(tmp_path / "cleared.db"),
        enable_sampler=False,
        min_password_len=8,
        allowed_hosts=TEST_HOSTS,
    )
    probe = ProbeClient(
        settings.probe_url, transport=httpx.MockTransport(FakeProbe().handler)
    )
    application = create_app(settings, probe=probe)
    with TestClient(application) as client:
        for _ in range(2):
            assert (
                client.post(f"{API}/auth/login", json={"password": "nope"}).status_code
                == 401
            )
        assert (
            client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD}).status_code
            == 200
        )
        assert state_of(application).store.login_failures(0.0) == []


def test_login_throttle_uses_forwarded_ip_when_trusted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MANGER_ADMIN_PASSWORD", ADMIN_PASSWORD)
    settings = Settings(
        db_path=str(tmp_path / "trusted.db"),
        enable_sampler=False,
        min_password_len=8,
        allowed_hosts=TEST_HOSTS,
        trust_proxy=True,
    )
    probe = ProbeClient(
        settings.probe_url, transport=httpx.MockTransport(FakeProbe().handler)
    )
    application = create_app(settings, probe=probe)
    with TestClient(application) as client:
        noisy = {"x-forwarded-for": "203.0.113.9"}
        for _ in range(5):
            response = client.post(
                f"{API}/auth/login", json={"password": "nope"}, headers=noisy
            )
            assert response.status_code == 401
        blocked = client.post(f"{API}/auth/login", json={"password": "nope"}, headers=noisy)
        assert blocked.status_code == 429

        # 另一个来源 IP 不应该被同一桶连带封锁。
        other = {"x-forwarded-for": "198.51.100.7"}
        fresh = client.post(
            f"{API}/auth/login", json={"password": ADMIN_PASSWORD}, headers=other
        )
        assert fresh.status_code == 200

        store = state_of(application).store
        with sqlite3.connect(store.path) as conn:
            row = conn.execute("SELECT client_ip FROM sessions").fetchone()
        assert row is not None
        assert row[0] == "198.51.100.7"


def test_session_anonymous(client: TestClient) -> None:
    response = client.get(f"{API}/auth/session")
    assert response.status_code == 200
    payload = response.json()
    assert payload["authenticated"] is False
    assert payload["csrf_token"] is None


def test_session_after_login(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/auth/session")
    assert response.status_code == 200
    payload = response.json()
    assert payload["authenticated"] is True
    assert payload["csrf_token"] == csrf


def test_csrf_required_for_writes(client: TestClient, csrf: str) -> None:
    body = {"ids": [1]}
    missing = client.post(f"{API}/rules/delete", json=body)
    assert missing.status_code == 403
    assert missing.json()["error"]["code"] == "csrf_invalid"

    wrong = client.post(f"{API}/rules/delete", json=body, headers={CSRF_HEADER: "not-the-token"})
    assert wrong.status_code == 403

    read = client.get(f"{API}/rules")
    assert read.status_code == 200


def test_logout_revokes_session(client: TestClient, csrf: str) -> None:
    response = client.post(f"{API}/auth/logout", headers={CSRF_HEADER: csrf})
    assert response.status_code == 200
    assert response.json()["authenticated"] is False
    assert client.get(f"{API}/auth/session").json()["authenticated"] is False
    assert client.get(f"{API}/rules").status_code == 401


def test_session_expires(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MANGER_ADMIN_PASSWORD", ADMIN_PASSWORD)
    application, client = _make_client(tmp_path)
    with client:
        login = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
        assert login.status_code == 200
        time.sleep(0.01)
        store = state_of(application).store
        with sqlite3.connect(store.path) as conn:
            conn.execute("UPDATE sessions SET expires_at = ?", (int(time.time()) - 1,))
            conn.commit()
        payload = client.get(f"{API}/auth/session").json()
        assert payload["authenticated"] is False
        assert store.count_sessions() == 0


def test_password_hash_not_plaintext(client: TestClient, settings: Settings) -> None:
    with sqlite3.connect(settings.db_path) as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = 'password_hash'").fetchone()
    assert row is not None
    encoded = str(row[0])
    assert encoded.startswith("scrypt$")
    assert ADMIN_PASSWORD not in encoded


def test_bootstrap_flow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MANGER_ADMIN_PASSWORD", raising=False)
    application, client = _make_client(tmp_path)
    with client:
        token = state_of(application).bootstrap_token
        assert isinstance(token, str) and token

        bad = client.post(
            f"{API}/auth/bootstrap", json={"token": "wrong", "password": "long-enough-pass"}
        )
        assert bad.status_code == 401
        assert bad.json()["error"]["code"] == "bootstrap_invalid"

        good = client.post(
            f"{API}/auth/bootstrap", json={"token": token, "password": "long-enough-pass"}
        )
        assert good.status_code == 200
        assert good.json()["authenticated"] is True
        assert state_of(application).bootstrap_token is None

        again = client.post(
            f"{API}/auth/bootstrap", json={"token": token, "password": "long-enough-pass"}
        )
        assert again.status_code == 409
        assert again.json()["error"]["code"] == "already_initialized"


def test_bootstrap_rejects_short_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MANGER_ADMIN_PASSWORD", raising=False)
    application, client = _make_client(tmp_path)
    with client:
        token = state_of(application).bootstrap_token
        assert isinstance(token, str)
        response = client.post(
            f"{API}/auth/bootstrap", json={"token": token, "password": "short"}
        )
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "weak_password"
        assert state_of(application).store.password_hash() is None


def test_login_before_initialization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MANGER_ADMIN_PASSWORD", raising=False)
    _, client = _make_client(tmp_path)
    with client:
        response = client.post(f"{API}/auth/login", json={"password": "anything-long"})
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "not_initialized"
