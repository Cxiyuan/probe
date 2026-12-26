"""BFF 自有状态库（SQLite）：会话、meta、采样样本、配置草稿、操作审计。

严禁在此库保存 probe 的规则真身；规则只经 probe HTTP API 读写。
每个方法短连接，避免跨线程共享连接；WAL 由 initialize() 一次性设置。
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# v4（T-43）：新增 audit_events（BFF 写操作留痕）。建表全部是 IF NOT EXISTS，
# 旧库直接升级，不需要迁移脚本；版本号只用于排查「库对不对得上代码」。
SCHEMA_VERSION = 4


def _best_effort_chmod(path: Path, mode: int) -> None:
    """权限收紧失败（只读挂载、非属主）不阻断启动：部署侧有 systemd 加固。"""

    try:
        path.chmod(mode)
    except OSError:
        return


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    csrf_token TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    client_ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions (expires_at);
CREATE TABLE IF NOT EXISTS stats_samples (
    ts_ms INTEGER PRIMARY KEY,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_failures (
    client_ip TEXT NOT NULL,
    failed_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS login_failures_failed_at ON login_failures (failed_at);
CREATE TABLE IF NOT EXISTS config_drafts (
    revision TEXT PRIMARY KEY,
    content TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS config_drafts_created_at ON config_drafts (created_at);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL,
    client_ip TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL,
    action TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_events_ts_ms ON audit_events (ts_ms);
"""

# 草稿表只保留最新 N 份：内容本身不敏感于 probe 凭据（probe 的 token 不在配置里，
# 但为稳妥仍靠库文件 0600 + 只给已登录会话读取），保留太多没有收益。
DEFAULT_KEEP_DRAFTS = 20

# 审计保留期（T-43）：固定 90 天，不做成配置项——运维不需要「按需留痕」，
# 少一个能调错的旋钮。
AUDIT_RETENTION_S = 90 * 24 * 3600

# 单次历史查询最多取回的样本行数（24h/5s ≈ 17k、7d ≈ 121k，所以真会超）。
# 超出时按 stride 等距降采样并在响应里带 ``sampled``/``stride``，不做 LIMIT 静默截断。
MAX_SAMPLE_QUERY_ROWS = 5000


@dataclass(frozen=True, slots=True)
class SessionRow:
    token_hash: str
    csrf_token: str
    created_at: int
    expires_at: int
    client_ip: str

    def expired(self, now_s: int) -> bool:
        return now_s >= self.expires_at


@dataclass(frozen=True, slots=True)
class AuditRow:
    """一条审计事件：只记元数据，**不**含请求体/Cookie/CSRF/Authorization。"""

    id: int
    ts_ms: int
    actor: str
    method: str
    path: str
    status: int
    client_ip: str
    result: str
    action: str


@dataclass(frozen=True, slots=True)
class DraftRow:
    revision: str
    content: str
    sha256: str
    size: int
    created_at: int


class StateStore:
    def __init__(self, path: str) -> None:
        if not path.strip():
            raise ValueError("db path must not be empty")
        self._path = path
        self._lock = threading.Lock()

    @property
    def path(self) -> str:
        return self._path

    def initialize(self) -> None:
        parent = Path(self._path).parent
        existed = parent.exists()
        parent.mkdir(parents=True, exist_ok=True)
        # 只收紧自己新建的目录；已存在的公共目录（如 /var/lib）不擅自改权限。
        if not existed:
            _best_effort_chmod(parent, 0o700)
        with self._lock, closing(self._connect()) as conn:
            conn.executescript(SCHEMA)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                ("schema_version", str(SCHEMA_VERSION)),
            )
            conn.commit()
        _best_effort_chmod(Path(self._path), 0o600)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        # 外部进程（运维 sqlite3 CLI、第二实例）持锁时等待而不是立刻抛 locked。
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    @contextmanager
    def _cursor(self) -> Iterator[sqlite3.Cursor]:
        with self._lock, closing(self._connect()) as conn, conn:
            yield conn.cursor()

    def get_meta(self, key: str) -> str | None:
        with self._cursor() as cursor:
            cursor.execute("SELECT value FROM meta WHERE key = ?", (key,))
            row = cursor.fetchone()
        if row is None:
            return None
        return str(row["value"])

    def set_meta(self, key: str, value: str) -> None:
        with self._cursor() as cursor:
            cursor.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def password_hash(self) -> str | None:
        return self.get_meta("password_hash")

    def set_password_hash(self, encoded: str) -> None:
        self.set_meta("password_hash", encoded)

    def create_session(self, row: SessionRow) -> None:
        with self._cursor() as cursor:
            cursor.execute(
                "INSERT OR REPLACE INTO sessions "
                "(token_hash, csrf_token, created_at, expires_at, client_ip) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    row.token_hash,
                    row.csrf_token,
                    row.created_at,
                    row.expires_at,
                    row.client_ip,
                ),
            )

    def get_session(self, token_hash: str) -> SessionRow | None:
        with self._cursor() as cursor:
            cursor.execute(
                "SELECT token_hash, csrf_token, created_at, expires_at, client_ip "
                "FROM sessions WHERE token_hash = ?",
                (token_hash,),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        return SessionRow(
            token_hash=str(row["token_hash"]),
            csrf_token=str(row["csrf_token"]),
            created_at=int(row["created_at"]),
            expires_at=int(row["expires_at"]),
            client_ip=str(row["client_ip"]),
        )

    def delete_session(self, token_hash: str) -> None:
        with self._cursor() as cursor:
            cursor.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def delete_all_sessions(self) -> int:
        """凭据轮换时整表清空，返回被吊销的会话数。"""

        with self._cursor() as cursor:
            cursor.execute("SELECT COUNT(*) AS total FROM sessions")
            row = cursor.fetchone()
            total = int(row["total"]) if row is not None else 0
            cursor.execute("DELETE FROM sessions")
            return total

    def rotate_password(self, encoded: str) -> int:
        """口令轮换的**单事务**：更新 ``password_hash`` + 清空会话，返回吊销数。

        QA P1：以前是「先 ``set_password_hash``、再 ``delete_all_sessions``」两次
        独立提交，第二步失败就留下「口令已换、旧会话仍可用」的中间态，而路由已经把
        ``sessions_revoked`` 当成成功返回。这里两条语句共享同一个事务（``_cursor``
        正常结束才提交），任一步抛错整体回滚：库里要么是旧口令 + 旧会话，要么是
        新口令 + 零会话，不存在半成品。
        """

        with self._cursor() as cursor:
            cursor.execute("SELECT COUNT(*) AS total FROM sessions")
            row = cursor.fetchone()
            total = int(row["total"]) if row is not None else 0
            cursor.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                ("password_hash", encoded),
            )
            cursor.execute("DELETE FROM sessions")
            return total

    def purge_expired(self, now_s: int) -> int:
        with self._cursor() as cursor:
            cursor.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_s,))
            return int(cursor.rowcount)

    def count_sessions(self) -> int:
        with self._cursor() as cursor:
            cursor.execute("SELECT COUNT(*) AS total FROM sessions")
            row = cursor.fetchone()
        return int(row["total"]) if row is not None else 0

    # ---- P1：采样落库（P0 只建表，不写入） ----

    def insert_sample(self, ts_ms: int, payload: str) -> None:
        with self._cursor() as cursor:
            cursor.execute(
                "INSERT OR REPLACE INTO stats_samples (ts_ms, payload) VALUES (?, ?)",
                (ts_ms, payload),
            )

    def list_samples(
        self,
        from_ms: int,
        limit: int = MAX_SAMPLE_QUERY_ROWS,
        *,
        stride: int = 1,
    ) -> list[tuple[int, str]]:
        """按 ``ts_ms`` 升序取窗口内的样本。

        ``stride > 1`` 时做**有标识的等距降采样**：从第 0 条起每 ``stride`` 条取一条，
        并恒保留最后一条（窗口尾部不能丢）。这是 QA P1 的修复点：以前直接
        ``LIMIT 5000`` 会把 24h/7d 窗口的尾部悄悄截掉，调用方无从得知。

        ``stride`` 由调用方按 ``count_samples_since()`` 算出（``ceil(n / 上限)``），
        结果行数最多 ``上限 + 1``，所以这里的 ``limit`` 只是防御性上限。
        """

        step = max(1, stride)
        cap = max(1, min(limit, 100000))
        with self._cursor() as cursor:
            if step == 1:
                cursor.execute(
                    "SELECT ts_ms, payload FROM stats_samples WHERE ts_ms >= ? "
                    "ORDER BY ts_ms ASC LIMIT ?",
                    (from_ms, cap),
                )
            else:
                # 窗口函数取行号：rn % step = 0 是等距骨架，rn = total - 1 保证末条在。
                cursor.execute(
                    "WITH windowed AS ("
                    "SELECT ts_ms, payload, "
                    "ROW_NUMBER() OVER (ORDER BY ts_ms ASC) - 1 AS rn, "
                    "COUNT(*) OVER () AS total "
                    "FROM stats_samples WHERE ts_ms >= ?) "
                    "SELECT ts_ms, payload FROM windowed "
                    "WHERE rn % ? = 0 OR rn = total - 1 "
                    "ORDER BY ts_ms ASC LIMIT ?",
                    (from_ms, step, cap + 1),
                )
            rows = cursor.fetchall()
        return [(int(row["ts_ms"]), str(row["payload"])) for row in rows]

    def purge_samples(self, before_ms: int) -> int:
        with self._cursor() as cursor:
            cursor.execute("DELETE FROM stats_samples WHERE ts_ms < ?", (before_ms,))
            return int(cursor.rowcount)

    def count_samples(self) -> int:
        with self._cursor() as cursor:
            cursor.execute("SELECT COUNT(*) AS total FROM stats_samples")
            row = cursor.fetchone()
        return int(row["total"]) if row is not None else 0

    def count_samples_since(self, from_ms: int) -> int:
        """窗口内的样本总数（降采样前的真实条数）。"""

        with self._cursor() as cursor:
            cursor.execute(
                "SELECT COUNT(*) AS total FROM stats_samples WHERE ts_ms >= ?",
                (from_ms,),
            )
            row = cursor.fetchone()
        return int(row["total"]) if row is not None else 0

    # ---- 登录失败记录（重启不清零；wall clock 秒） ----

    def record_login_failure(self, key: str, failed_at: float) -> None:
        with self._cursor() as cursor:
            cursor.execute(
                "INSERT INTO login_failures (client_ip, failed_at) VALUES (?, ?)",
                (key, failed_at),
            )

    def login_failures(self, since_s: float) -> list[tuple[str, float]]:
        with self._cursor() as cursor:
            cursor.execute(
                "SELECT client_ip, failed_at FROM login_failures "
                "WHERE failed_at >= ? ORDER BY failed_at ASC",
                (since_s,),
            )
            rows = cursor.fetchall()
        return [(str(row["client_ip"]), float(row["failed_at"])) for row in rows]

    def purge_login_failures(self, before_s: float) -> int:
        with self._cursor() as cursor:
            cursor.execute("DELETE FROM login_failures WHERE failed_at < ?", (before_s,))
            return int(cursor.rowcount)

    def delete_login_failures(self, key: str) -> int:
        with self._cursor() as cursor:
            cursor.execute("DELETE FROM login_failures WHERE client_ip = ?", (key,))
            return int(cursor.rowcount)

    # ---- 配置草稿（按规范化文本的 sha256 寻址；同内容同 revision） ----

    def put_draft(
        self,
        revision: str,
        content: str,
        sha256: str,
        size: int,
        created_at: int,
    ) -> DraftRow:
        """写入草稿；同 revision 幂等（保留首次写入的 created_at）。"""

        with self._cursor() as cursor:
            cursor.execute(
                "INSERT INTO config_drafts (revision, content, sha256, size, created_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(revision) DO NOTHING",
                (revision, content, sha256, size, created_at),
            )
        row = self.get_draft(revision)
        if row is None:  # pragma: no cover - 刚写入的行读不到属于库损坏
            raise sqlite3.Error(f"config draft {revision} vanished after insert")
        return row

    def get_draft(self, revision: str) -> DraftRow | None:
        with self._cursor() as cursor:
            cursor.execute(
                "SELECT revision, content, sha256, size, created_at "
                "FROM config_drafts WHERE revision = ?",
                (revision,),
            )
            row = cursor.fetchone()
        return None if row is None else _draft_row(row)

    def latest_draft(self) -> DraftRow | None:
        with self._cursor() as cursor:
            cursor.execute(
                "SELECT revision, content, sha256, size, created_at "
                "FROM config_drafts ORDER BY created_at DESC, rowid DESC LIMIT 1"
            )
            row = cursor.fetchone()
        return None if row is None else _draft_row(row)

    def prune_drafts(self, keep: int = DEFAULT_KEEP_DRAFTS) -> int:
        """只留最新 ``keep`` 份（created_at 相同按插入顺序）；返回删掉的行数。"""

        limit = max(1, keep)
        with self._cursor() as cursor:
            cursor.execute(
                "DELETE FROM config_drafts WHERE revision NOT IN ("
                "SELECT revision FROM config_drafts "
                "ORDER BY created_at DESC, rowid DESC LIMIT ?)",
                (limit,),
            )
            return int(cursor.rowcount)

    def count_drafts(self) -> int:
        with self._cursor() as cursor:
            cursor.execute("SELECT COUNT(*) AS total FROM config_drafts")
            row = cursor.fetchone()
        return int(row["total"]) if row is not None else 0

    # ---- 操作审计（T-43：谁、何时、对什么、做了什么、结果） ----

    def append_audit(
        self,
        *,
        ts_ms: int,
        actor: str,
        method: str,
        path: str,
        status: int,
        client_ip: str,
        result: str,
        action: str,
    ) -> int:
        """写一条审计事件，返回自增 id。

        调用方（中间件）必须自己兜住异常：审计写失败不能影响原请求的响应。
        """

        with self._cursor() as cursor:
            cursor.execute(
                "INSERT INTO audit_events "
                "(ts_ms, actor, method, path, status, client_ip, result, action) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (ts_ms, actor, method, path, status, client_ip, result, action),
            )
            return int(cursor.lastrowid or 0)

    def list_audit(
        self,
        limit: int = 100,
        *,
        since_ms: int | None = None,
        action: str | None = None,
        result: str | None = None,
        before_ts_ms: int | None = None,
        before_id: int | None = None,
    ) -> list[AuditRow]:
        """按 ``ts_ms`` 倒序（同毫秒按 id 倒序）取审计事件。

        过滤条件全部可组合；``before_ts_ms`` + ``before_id`` 是 ``(ts_ms, id)``
        逆向游标（两者必须同时给），用于翻过 ``limit`` 上限看更早的事件。
        ``limit`` 在这里只做防御性夹取，合法区间由路由校验。
        """

        clauses: list[str] = []
        params: list[Any] = []
        if since_ms is not None:
            clauses.append("ts_ms >= ?")
            params.append(since_ms)
        if action:
            clauses.append("action = ?")
            params.append(action)
        if result:
            clauses.append("result = ?")
            params.append(result)
        if before_ts_ms is not None and before_id is not None:
            # 严格早于游标：同毫秒内按 id 继续向前，不重复也不丢行。
            clauses.append("(ts_ms < ? OR (ts_ms = ? AND id < ?))")
            params.extend([before_ts_ms, before_ts_ms, before_id])
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 1000)))
        with self._cursor() as cursor:
            cursor.execute(
                "SELECT id, ts_ms, actor, method, path, status, client_ip, result, action "
                f"FROM audit_events{where} ORDER BY ts_ms DESC, id DESC LIMIT ?",
                params,
            )
            rows = cursor.fetchall()
        return [_audit_row(row) for row in rows]

    def purge_audit(self, before_ms: int) -> int:
        with self._cursor() as cursor:
            cursor.execute("DELETE FROM audit_events WHERE ts_ms < ?", (before_ms,))
            return int(cursor.rowcount)

    def count_audit(self) -> int:
        with self._cursor() as cursor:
            cursor.execute("SELECT COUNT(*) AS total FROM audit_events")
            row = cursor.fetchone()
        return int(row["total"]) if row is not None else 0


def _audit_row(row: sqlite3.Row) -> AuditRow:
    return AuditRow(
        id=int(row["id"]),
        ts_ms=int(row["ts_ms"]),
        actor=str(row["actor"]),
        method=str(row["method"]),
        path=str(row["path"]),
        status=int(row["status"]),
        client_ip=str(row["client_ip"]),
        result=str(row["result"]),
        action=str(row["action"]),
    )


def _draft_row(row: sqlite3.Row) -> DraftRow:
    return DraftRow(
        revision=str(row["revision"]),
        content=str(row["content"]),
        sha256=str(row["sha256"]),
        size=int(row["size"]),
        created_at=int(row["created_at"]),
    )
