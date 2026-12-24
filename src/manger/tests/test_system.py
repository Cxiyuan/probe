"""系统信息：给系统调用降级、/proc 解析。"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from manger.sysinfo import read_proc, read_unit_status
from tests.conftest import API

SYSTEMCTL_OUTPUT = "\n".join(
    (
        "ActiveState=active",
        "SubState=running",
        "MainPID=4242",
        "NRestarts=2",
        "ExecMainStartTimestamp=Mon 2024-01-01 00:00:00 UTC",
        "",
    )
)


def test_system_shape(
    client: TestClient, csrf: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "manger.routes.system.collect_system_state",
        lambda unit: {
            "unit": {
                "unit": unit,
                "active_state": "active",
                "sub_state": "running",
                "main_pid": 4242,
                "restarts": 2,
                "exec_main_start": "Mon",
            },
            "process": {"pid": 4242, "state": "S", "threads": 3, "rss_bytes": 8192},
            "degraded": False,
        },
    )

    response = client.get(f"{API}/system")
    assert response.status_code == 200
    payload = response.json()
    assert payload["bff"]["phase"] == "P0"
    assert payload["bff"]["probe_url"] == "http://127.0.0.1:8787"
    assert payload["unit"]["main_pid"] == 4242
    assert payload["process"]["threads"] == 3
    assert payload["degraded"] is False
    assert payload["probe"]["available"] is True
    assert payload["probe"]["version"] == "v1.1.2"


def test_system_degrades(
    client: TestClient, csrf: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "manger.routes.system.collect_system_state",
        lambda unit: {"unit": None, "process": None, "degraded": True},
    )

    response = client.get(f"{API}/system")
    assert response.status_code == 200
    payload = response.json()
    assert payload["unit"] is None
    assert payload["process"] is None
    assert payload["degraded"] is True


def test_read_unit_status_parses_output() -> None:
    def runner(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=["systemctl"], returncode=0, stdout=SYSTEMCTL_OUTPUT, stderr=""
        )

    status = read_unit_status("probe.service", runner)
    assert status is not None
    assert status.active_state == "active"
    assert status.sub_state == "running"
    assert status.main_pid == 4242
    assert status.restarts == 2
    assert status.unit == "probe.service"


def test_read_unit_status_degrades() -> None:
    def missing(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("systemctl")

    def failing(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=["systemctl"], returncode=1, stdout="", stderr="boom"
        )

    assert read_unit_status("probe.service", missing) is None
    assert read_unit_status("probe.service", failing) is None


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="requires procfs")
def test_read_proc_self() -> None:
    import os

    info = read_proc(os.getpid())
    assert info is not None
    assert info.pid == os.getpid()
    assert info.threads >= 1
    assert info.rss_bytes > 0
    assert len(info.state) == 1


def test_read_proc_missing() -> None:
    assert read_proc(0) is None
    assert read_proc(2_000_000_000) is None
