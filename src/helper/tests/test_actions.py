"""动作白名单：参数封闭、argv 常量、无 shell、开关与退出码映射。"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from probe_helper.actions import (
    REGISTRY,
    SPECS,
    Actions,
    InvalidParamsError,
    PathNotAllowedError,
    UnknownActionError,
    UnsupportedError,
    UpstreamFailedError,
    UpstreamTimeoutError,
    run_command,
    subprocess_env,
    tail_text,
)
from probe_helper.settings import PROBE_UNIT, SYSTEMCTL_BIN
from tests.conftest import FakeRunner


def make_actions(
    config_dir: Path,
    runner: FakeRunner,
    *,
    allow_restart: bool = False,
    timeout: float = 10.0,
) -> Actions:
    return Actions(
        probe_bin="/opt/probe/bin/probe",
        allow_restart=allow_restart,
        config_dir=str(config_dir),
        subprocess_timeout_s=timeout,
        runner=runner,
    )


def test_registry_is_exactly_the_v1_whitelist() -> None:
    assert [spec.name for spec in SPECS] == [
        "config.validate",
        "config.apply",
        "system.restart_probe",
        "ping",
    ]
    assert set(REGISTRY) == {spec.name for spec in SPECS}
    assert [spec.name for spec in SPECS if not spec.implemented] == ["config.apply"]


@pytest.mark.parametrize(
    "action",
    ["", "Ping", "ping ", "config.validate2", "config.*", "system.restart", "shell"],
)
def test_unknown_actions_are_rejected(config_dir: Path, runner: FakeRunner, action: str) -> None:
    actions = make_actions(config_dir, runner)
    with pytest.raises(UnknownActionError) as excinfo:
        actions.invoke(action, {})
    assert excinfo.value.status == 404
    assert runner.calls == []


def test_ping_has_no_subprocess(config_dir: Path, runner: FakeRunner) -> None:
    result = make_actions(config_dir, runner).invoke("ping", {})
    assert result["pong"] is True
    assert result["service"] == "probe-helper"
    assert "version" in result
    assert runner.calls == []


def test_config_apply_is_unsupported(config_dir: Path, runner: FakeRunner) -> None:
    actions = make_actions(config_dir, runner)
    with pytest.raises(UnsupportedError) as excinfo:
        actions.invoke("config.apply", {"path": str(config_dir / "probe.json")})
    assert excinfo.value.code == "unsupported"
    assert excinfo.value.status == 501
    assert runner.calls == []


def test_config_validate_uses_fixed_argv(config_dir: Path, runner: FakeRunner) -> None:
    target = config_dir / "probe.json"
    result = make_actions(config_dir, runner).invoke("config.validate", {"path": str(target)})
    assert runner.last_argv == ["/opt/probe/bin/probe", "--check-config", os.path.realpath(target)]
    assert runner.calls[0].timeout == 10.0
    assert result["path"] == os.path.realpath(target)
    assert result["exit_code"] == 0
    assert result["valid"] is True
    assert result["stderr_tail"] == ""


def test_config_validate_exit_2_is_a_normal_result(config_dir: Path) -> None:
    runner = FakeRunner(returncode=2, stderr=b'{"error":"bad config"}')
    result = make_actions(config_dir, runner).invoke(
        "config.validate", {"path": str(config_dir / "probe.json")}
    )
    assert result["exit_code"] == 2
    assert result["valid"] is False
    assert "bad config" in result["stderr_tail"]


def test_config_validate_unexpected_exit_raises_upstream_failed(config_dir: Path) -> None:
    runner = FakeRunner(returncode=1, stderr=b"boom")
    with pytest.raises(UpstreamFailedError) as excinfo:
        make_actions(config_dir, runner).invoke(
            "config.validate", {"path": str(config_dir / "probe.json")}
        )
    assert excinfo.value.code == "upstream_failed"
    assert excinfo.value.status == 502
    assert "boom" in str(excinfo.value)


def test_config_validate_timeout_raises_upstream_timeout(config_dir: Path) -> None:
    runner = FakeRunner(raises=subprocess.TimeoutExpired(cmd="probe", timeout=10))
    with pytest.raises(UpstreamTimeoutError) as excinfo:
        make_actions(config_dir, runner).invoke(
            "config.validate", {"path": str(config_dir / "probe.json")}
        )
    assert excinfo.value.code == "upstream_timeout"
    assert excinfo.value.status == 504


def test_config_validate_missing_binary_raises_upstream_failed(config_dir: Path) -> None:
    runner = FakeRunner(raises=FileNotFoundError(2, "No such file or directory"))
    with pytest.raises(UpstreamFailedError):
        make_actions(config_dir, runner).invoke(
            "config.validate", {"path": str(config_dir / "probe.json")}
        )


def test_config_validate_rejects_path_outside_base(config_dir: Path, runner: FakeRunner) -> None:
    with pytest.raises(PathNotAllowedError):
        make_actions(config_dir, runner).invoke("config.validate", {"path": "/etc/hostname.json"})
    assert runner.calls == []


def test_missing_and_extra_params_are_rejected(config_dir: Path, runner: FakeRunner) -> None:
    actions = make_actions(config_dir, runner)
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.validate", {})
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.validate", {"path": "x", "extra": "y"})
    with pytest.raises(InvalidParamsError):
        actions.invoke("ping", {"verbose": True})
    with pytest.raises(InvalidParamsError):
        actions.invoke("system.restart_probe", {"unit": "probe.service"})
    assert runner.calls == []


def test_restart_is_disabled_by_default(config_dir: Path, runner: FakeRunner) -> None:
    with pytest.raises(UnsupportedError) as excinfo:
        make_actions(config_dir, runner).invoke("system.restart_probe", {})
    assert excinfo.value.code == "unsupported"
    assert excinfo.value.status == 501
    assert runner.calls == []


def test_restart_uses_fixed_command_when_enabled(config_dir: Path) -> None:
    runner = FakeRunner()
    result = make_actions(config_dir, runner, allow_restart=True).invoke(
        "system.restart_probe", {}
    )
    assert runner.last_argv == [SYSTEMCTL_BIN, "restart", PROBE_UNIT]
    assert SYSTEMCTL_BIN == "/usr/bin/systemctl"
    assert result == {"unit": "probe.service", "exit_code": 0, "stderr_tail": ""}


def test_restart_failure_is_reported(config_dir: Path) -> None:
    runner = FakeRunner(returncode=5, stderr=b"Job failed")
    with pytest.raises(UpstreamFailedError) as excinfo:
        make_actions(config_dir, runner, allow_restart=True).invoke("system.restart_probe", {})
    assert excinfo.value.status == 502
    assert "Job failed" in str(excinfo.value)


def test_stderr_tail_is_truncated(config_dir: Path) -> None:
    runner = FakeRunner(returncode=2, stderr=b"e" * 10_000)
    result = make_actions(config_dir, runner).invoke(
        "config.validate", {"path": str(config_dir / "probe.json")}
    )
    assert len(result["stderr_tail"]) == 4096
    assert result["stderr_tail"] == "e" * 4096


def test_tail_text_handles_invalid_utf8() -> None:
    assert tail_text(b"\xff\xfeok") == "\ufffd\ufffdok"
    assert tail_text(b"abcdef", limit=3) == "def"


def test_subprocess_env_only_passes_allowlisted_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROBE_API_TOKEN", "token-value")
    monkeypatch.setenv("HOME", "/root")
    monkeypatch.setenv("HELPER_SECRET", "must-not-leak")
    env = subprocess_env()
    assert env["PROBE_API_TOKEN"] == "token-value"
    assert "HOME" not in env
    assert "HELPER_SECRET" not in env
    assert env["PATH"].startswith("/usr/local/sbin:")


def test_run_command_does_not_use_a_shell() -> None:
    # 空参数里的元字符必须原样成为 argv 的一部分，不能被 shell 解释。
    completed = run_command(
        [sys.executable, "-c", "import sys; print(sys.argv[1])", "$(id); rm -rf /"],
        timeout=30,
    )
    assert completed.returncode == 0
    assert completed.stdout.strip() == b"$(id); rm -rf /"


def test_run_command_rejects_nul_bytes() -> None:
    with pytest.raises(ValueError):
        run_command([sys.executable, "-c", "print(1)\x00"], timeout=5)
