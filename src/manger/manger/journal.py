"""运行日志读取：journald 优先，失败即明确降级。

BFF 只读；不给 BFF sudo、不给 docker 组。部署时把 probe-ui 加入
systemd-journal 组即可读 journald。
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

PRIORITY_NAMES: tuple[str, ...] = (
    "emerg",
    "alert",
    "crit",
    "err",
    "warning",
    "notice",
    "info",
    "debug",
)
LEVEL_RANK: dict[str, int] = {name: rank for rank, name in enumerate(PRIORITY_NAMES)}

# 别名里不做运行时下标：CompletedProcess 的可下标性依赖 CPython 版本，
# 用 Any 保住导入期安全，调用处仍有类型标注。
Runner = Callable[..., Any]


class JournalUnavailable(RuntimeError):
    """journalctl 缺失、无权限或返回非零。"""


@dataclass(frozen=True, slots=True)
class LogEntry:
    ts: str
    level: str
    unit: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "ts": self.ts,
            "level": self.level,
            "unit": self.unit,
            "message": self.message,
        }


def level_rank(name: str) -> int | None:
    return LEVEL_RANK.get(name.strip().lower())


def entry_matches_level(level: str, min_rank: int | None) -> bool:
    """``min_rank`` 为空表示不过滤；否则只放行不小于该严重度（数字不大于）的记录。

    ``/logs`` 的批量读取与 ``/logs/stream`` 的实时流共用这一判定，避免两处口径漂移。
    """

    if min_rank is None:
        return True
    return LEVEL_RANK.get(level, len(PRIORITY_NAMES)) <= min_rank


def _usec_to_iso(raw: Any) -> str:
    try:
        usec = int(str(raw), 10)
    except (TypeError, ValueError):
        return ""
    try:
        return datetime.fromtimestamp(usec / 1_000_000, tz=UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def _decode_message(raw: Any) -> str:
    if isinstance(raw, str):
        return raw
    if isinstance(raw, list):
        data = bytes(item for item in raw if isinstance(item, int) and 0 <= item <= 255)
        return data.decode("utf-8", errors="replace")
    return "" if raw is None else str(raw)


def _priority_name(raw: Any) -> str:
    try:
        rank = int(str(raw), 10)
    except (TypeError, ValueError):
        return "info"
    if 0 <= rank < len(PRIORITY_NAMES):
        return PRIORITY_NAMES[rank]
    return "info"


def _strip_ansi(text: str) -> str:
    out: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        ch = text[index]
        if ch != "\x1b":
            out.append(ch)
            index += 1
            continue
        index += 1
        if index < length and text[index] == "[":
            index += 1
            while index < length and not text[index].isalpha():
                index += 1
            index += 1
    return "".join(out)


def entry_from_record(record: Any, unit: str) -> LogEntry | None:
    """一条 journald JSON 记录 → ``LogEntry``；非对象返回 None（调用方跳过）。"""

    if not isinstance(record, dict):
        return None
    return LogEntry(
        ts=_usec_to_iso(record.get("__REALTIME_TIMESTAMP")),
        level=_priority_name(record.get("PRIORITY")),
        unit=str(record.get("_SYSTEMD_UNIT") or record.get("SYSLOG_IDENTIFIER") or unit),
        message=_strip_ansi(_decode_message(record.get("MESSAGE"))),
    )


def parse_record_line(line: str, unit: str) -> LogEntry | None:
    """一行 stdout → ``LogEntry``。

    坏 JSON、非对象、空行一律返回 None：调用方跳过这一行，绝不能让一条脏行断掉
    整条日志流（实时流里尤其致命）。
    """

    text = line.strip()
    if not text:
        return None
    try:
        record = json.loads(text)
    except json.JSONDecodeError:
        return None
    return entry_from_record(record, unit)


def build_command(unit: str, limit: int, since: str | None) -> list[str]:
    command = [
        "journalctl",
        "--unit",
        unit,
        "--output=json",
        "--no-pager",
        "--lines",
        str(limit),
    ]
    if since:
        command.extend(["--since", since])
    return command


def read_journal(
    unit: str,
    limit: int,
    *,
    since: str | None = None,
    min_rank: int | None = None,
    runner: Runner | None = None,
) -> list[LogEntry]:
    """返回最多 ``limit`` 条，按时间升序；``min_rank`` 过滤严重度（含）。"""

    execute: Runner = runner if runner is not None else subprocess.run
    command = build_command(unit, limit, since)
    try:
        completed = execute(
            command,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except FileNotFoundError as exc:
        raise JournalUnavailable("journalctl is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise JournalUnavailable("journalctl timed out") from exc
    except OSError as exc:
        raise JournalUnavailable(f"journalctl failed: {exc}") from exc

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip().splitlines()
        detail = stderr[-1] if stderr else f"exit {completed.returncode}"
        raise JournalUnavailable(f"journalctl exited with {completed.returncode}: {detail}")

    entries: list[LogEntry] = []
    for line in (completed.stdout or "").splitlines():
        entry = parse_record_line(line, unit)
        if entry is None:
            continue
        if not entry_matches_level(entry.level, min_rank):
            continue
        entries.append(entry)
    if len(entries) > limit:
        entries = entries[-limit:]
    return entries


def validate_since(text: str) -> bool:
    """只允许 journalctl 的几类安全写法，避免把任意参数透给 CLI。"""

    value = text.strip()
    if not value:
        return False
    if value in {"today", "yesterday", "now"}:
        return True
    if value[0] == "-":
        return value[1:].isdigit() or _relative(value[1:])
    if _relative(value):
        return True
    return _iso_like(value)


def _relative(text: str) -> bool:
    return len(text) > 1 and text[-1] in "smhdw" and text[:-1].isdigit()


def _iso_like(text: str) -> bool:
    candidates: Sequence[str] = ("%Y-%m-%d", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S")
    for fmt in candidates:
        try:
            datetime.strptime(text, fmt)
        except ValueError:
            continue
        return True
    return False
