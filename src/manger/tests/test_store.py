"""BFF 自有 SQLite 状态：文件权限、样本/失败记录生命周期、维护扫除。"""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger.app import run_maintenance
from manger.routes.deps import state_of
from manger.store import SessionRow, StateStore


def test_store_file_permissions(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "nested" / "manger.db"))
    store.initialize()
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(Path(store.path).parent).st_mode) == 0o700


def test_store_keeps_preexisting_parent_permissions(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    store = StateStore(str(shared / "manger.db"))
    store.initialize()
    assert stat.S_IMODE(os.stat(shared).st_mode) == 0o755
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600


def test_sample_lifecycle(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "samples.db"))
    store.initialize()
    store.insert_sample(1000, '{"a":1}')
    store.insert_sample(2000, '{"a":2}')
    assert store.count_samples() == 2
    assert store.list_samples(1500) == [(2000, '{"a":2}')]
    assert store.purge_samples(1500) == 1
    assert store.count_samples() == 1


def test_login_failure_lifecycle(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "failures.db"))
    store.initialize()
    store.record_login_failure("login:a", 10.0)
    store.record_login_failure("login:a", 20.0)
    store.record_login_failure("login:b", 20.0)
    assert store.login_failures(0.0) == [
        ("login:a", 10.0),
        ("login:a", 20.0),
        ("login:b", 20.0),
    ]
    assert store.login_failures(15.0) == [("login:a", 20.0), ("login:b", 20.0)]
    assert store.delete_login_failures("login:a") == 2
    assert store.purge_login_failures(25.0) == 1
    assert store.login_failures(0.0) == []


def test_run_maintenance_purges_expired_rows(
    client: TestClient, app: FastAPI, csrf: str
) -> None:
    state = state_of(app)
    now_s = int(time.time())
    now_ms = now_s * 1000
    state.store.insert_sample(now_ms - 2 * 86400 * 1000, "{}")
    state.store.insert_sample(now_ms, "{}")
    state.store.record_login_failure("login:old", time.time() - 3600)
    state.store.record_login_failure("login:new", time.time())
    state.store.create_session(
        SessionRow(
            token_hash="expired-token",
            csrf_token="x",
            created_at=0,
            expires_at=now_s - 1,
            client_ip="",
        )
    )

    run_maintenance(state)

    assert state.store.count_samples() == 1
    # csrf 夹具建立的会话未过期，过期会话被清掉。
    assert state.store.count_sessions() == 1
    assert [key for key, _ in state.store.login_failures(0.0)] == ["login:new"]
