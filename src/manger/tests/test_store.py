"""BFF 自有 SQLite 状态：文件权限、样本/失败记录生命周期、维护扫除。"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import time
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger.app import run_maintenance
from manger.routes.deps import state_of
from manger.store import SessionRow, StateStore

# v3 的建表集合（v4 之前的现行形状：没有 audit_events）。用它模拟老库直接升级。
V3_SCHEMA = """
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    csrf_token TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    client_ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX sessions_expires_at ON sessions (expires_at);
CREATE TABLE stats_samples (
    ts_ms INTEGER PRIMARY KEY,
    payload TEXT NOT NULL
);
CREATE TABLE login_failures (
    client_ip TEXT NOT NULL,
    failed_at REAL NOT NULL
);
CREATE INDEX login_failures_failed_at ON login_failures (failed_at);
CREATE TABLE config_drafts (
    revision TEXT PRIMARY KEY,
    content TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX config_drafts_created_at ON config_drafts (created_at);
INSERT INTO meta (key, value) VALUES ('schema_version', '3');
"""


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


def test_draft_lifecycle(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "drafts.db"))
    store.initialize()
    assert store.latest_draft() is None
    assert store.get_draft("a" * 64) is None

    first = store.put_draft("a" * 64, '{\n  "a": 1\n}', "a" * 64, 12, 100)
    assert first.created_at == 100
    assert store.latest_draft() == first
    assert store.count_drafts() == 1

    # 同 revision 幂等：保留首次 created_at，不新增行。
    again = store.put_draft("a" * 64, '{\n  "a": 1\n}', "a" * 64, 12, 999)
    assert again == first
    assert store.count_drafts() == 1

    for index in range(25):
        revision = f"{index:064x}"
        store.put_draft(revision, json.dumps({"n": index}), revision, 9, 200 + index)
    assert store.count_drafts() == 26
    assert store.prune_drafts(20) == 6
    assert store.count_drafts() == 20
    latest = store.latest_draft()
    assert latest is not None
    assert latest.revision == f"{24:064x}"
    assert store.get_draft("a" * 64) is None


def test_initialize_upgrades_v3_database(tmp_path: Path) -> None:
    """v3 → v4：旧表与旧数据保留，只新增 audit_events，无需迁移脚本。"""

    db_path = tmp_path / "v3.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(V3_SCHEMA)
    conn.execute(
        "INSERT INTO sessions (token_hash, csrf_token, created_at, expires_at, "
        "client_ip) VALUES ('hash', 'csrf', 10, 20, '127.0.0.1')"
    )
    conn.execute("INSERT INTO stats_samples (ts_ms, payload) VALUES (1000, '{\"a\":1}')")
    conn.execute(
        "INSERT INTO config_drafts (revision, content, sha256, size, created_at) "
        "VALUES ('rev', '{\"a\":1}', 'sha', 7, 5)"
    )
    conn.commit()
    conn.close()

    store = StateStore(str(db_path))
    store.initialize()

    # 版本号跟着代码走，旧数据一行不少。
    assert store.get_meta("schema_version") == "4"
    assert store.count_sessions() == 1
    assert store.count_samples() == 1
    assert store.list_samples(0) == [(1000, '{"a":1}')]
    latest = store.latest_draft()
    assert latest is not None and latest.revision == "rev"

    # 新表可用：空库可读，写入后可查可删。
    assert store.count_audit() == 0
    store.append_audit(
        ts_ms=2_000,
        actor="admin",
        method="POST",
        path="/api/ui/v1/rules",
        status=201,
        client_ip="127.0.0.1",
        result="ok",
        action="rules.create",
    )
    [row] = store.list_audit(limit=10)
    assert row.ts_ms == 2_000
    assert store.purge_audit(2_001) == 1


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


# ---- QA P1：口令轮换的原子性（换 hash + 清会话同一事务） ----


def _session(index: int) -> SessionRow:
    return SessionRow(
        token_hash=f"hash-{index}",
        csrf_token=f"csrf-{index}",
        created_at=1,
        expires_at=int(time.time()) + 600,
        client_ip="127.0.0.1",
    )


def test_rotate_password_updates_hash_and_revokes_sessions(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "rotate.db"))
    store.initialize()
    store.set_password_hash("old-hash")
    for index in range(3):
        store.create_session(_session(index))

    revoked = store.rotate_password("new-hash")

    assert revoked == 3
    assert store.password_hash() == "new-hash"
    assert store.count_sessions() == 0


def test_rotate_password_rolls_back_when_session_delete_fails(tmp_path: Path) -> None:
    """失败注入：删会话那一步炸了 → 口令与旧会话都必须原样保留，不留半成品。"""

    store = StateStore(str(tmp_path / "rotate-fail.db"))
    store.initialize()
    store.set_password_hash("old-hash")
    store.create_session(_session(0))

    conn = sqlite3.connect(store.path)
    try:
        conn.execute(
            "CREATE TRIGGER no_session_delete BEFORE DELETE ON sessions "
            "BEGIN SELECT RAISE(ABORT, 'injected session delete failure'); END"
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(sqlite3.Error):
        store.rotate_password("new-hash")

    # 事务回滚：不会出现「口令已换、旧会话还活着」或「口令换了但没吊销」。
    assert store.password_hash() == "old-hash"
    assert store.count_sessions() == 1


def test_count_and_stride_listing(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "stride.db"))
    store.initialize()
    for index in range(10):
        store.insert_sample(index * 1000, f'{{"ts_ms": {index * 1000}}}')

    assert store.count_samples_since(0) == 10
    assert store.count_samples_since(5000) == 5
    # stride=1 就是原来的顺序读取。
    assert [ts for ts, _ in store.list_samples(0)] == [index * 1000 for index in range(10)]
    # stride=4：第 0/4/8 条 + 末条（不静默丢尾部）。
    assert [ts for ts, _ in store.list_samples(0, stride=4)] == [0, 4000, 8000, 9000]
