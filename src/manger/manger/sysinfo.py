"""本机只读状态：systemd unit 与 /proc/<pid>/stat。

只读，绝不调用 systemctl restart / start / stop；特权动作属于 P1 的 root helper。
所有失败一律降级为 None，由路由返回 degraded=true 而不是 5xx。
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

# 别名里不做运行时下标：CompletedProcess 的可下标性依赖 CPython 版本，
# 用 Any 保住导入期安全，调用处仍有类型标注。
Runner = Callable[..., Any]

SYSTEMCTL_PROPERTIES = (
    "ActiveState",
    "SubState",
    "MainPID",
    "NRestarts",
    "ExecMainStartTimestamp",
)


@dataclass(frozen=True, slots=True)
class UnitStatus:
    unit: str
    active_state: str
    sub_state: str
    main_pid: int
    restarts: int
    exec_main_start: str

    def to_dict(self) -> dict[str, object]:
        return {
            "unit": self.unit,
            "active_state": self.active_state,
            "sub_state": self.sub_state,
            "main_pid": self.main_pid,
            "restarts": self.restarts,
            "exec_main_start": self.exec_main_start,
        }


@dataclass(frozen=True, slots=True)
class ProcInfo:
    pid: int
    state: str
    threads: int
    rss_bytes: int

    def to_dict(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "state": self.state,
            "threads": self.threads,
            "rss_bytes": self.rss_bytes,
        }


def _parse_pairs(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if not key:
            continue
        parsed[key.strip()] = value.strip()
    return parsed


def _first_int(value: str, default: int = 0) -> int:
    try:
        return int(value.strip(), 10)
    except (AttributeError, ValueError):
        return default


def read_unit_status(unit: str, runner: Runner | None = None) -> UnitStatus | None:
    execute: Runner = runner if runner is not None else subprocess.run
    command = ["systemctl", "show", unit, "--no-pager"]
    for prop in SYSTEMCTL_PROPERTIES:
        command.extend(["-p", prop])
    try:
        completed = execute(command, capture_output=True, text=True, timeout=3, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    parsed = _parse_pairs(completed.stdout or "")
    if not parsed:
        return None
    return UnitStatus(
        unit=unit,
        active_state=parsed.get("ActiveState", ""),
        sub_state=parsed.get("SubState", ""),
        main_pid=_first_int(parsed.get("MainPID", "0")),
        restarts=_first_int(parsed.get("NRestarts", "0")),
        exec_main_start=parsed.get("ExecMainStartTimestamp", ""),
    )


def _page_size() -> int:
    try:
        return int(os.sysconf("SC_PAGE_SIZE"))
    except (AttributeError, OSError, ValueError):
        return 4096


def read_proc(pid: int) -> ProcInfo | None:
    if pid <= 0:
        return None
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
            raw = handle.read()
    except OSError:
        return None
    close = raw.rfind(")")
    if close < 0:
        return None
    fields = raw[close + 1 :].split()
    # /proc/<pid>/stat：开括号后第 1 个是 state(field 3)，num_threads 是 field 20，
    # rss 是 field 24，因此索引分别是 0、17、21。
    if len(fields) < 22:
        return None
    state = fields[0]
    threads = _first_int(fields[17], 1)
    rss_pages = _first_int(fields[21], 0)
    return ProcInfo(
        pid=pid,
        state=state,
        threads=max(1, threads),
        rss_bytes=max(0, rss_pages) * _page_size(),
    )


def collect_system_state(unit: str, runner: Runner | None = None) -> dict[str, object]:
    """聚合 unit + 进程信息；任一环缺失只置空，不抛异常。"""

    status = read_unit_status(unit, runner)
    proc = read_proc(status.main_pid) if status is not None and status.main_pid > 0 else None
    degraded = status is None or proc is None
    return {
        "unit": status.to_dict() if status is not None else None,
        "process": proc.to_dict() if proc is not None else None,
        "degraded": degraded,
    }
