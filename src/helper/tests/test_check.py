"""配置与 `--check` 契约：合法退出 0（不建 socket），配错退出 2。"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from probe_helper.__main__ import describe, main
from probe_helper.peer import PeerPolicy, resolve_gid, resolve_uid
from probe_helper.settings import (
    CONFIG_DIR,
    PROBE_UNIT,
    SOCKET_PATH_DEFAULT,
    SYSTEMCTL_BIN,
    ConfigError,
    Settings,
)

MANAGED_ENV = (
    "HELPER_SOCKET_PATH",
    "HELPER_ALLOWED_UID",
    "HELPER_ALLOWED_GID",
    "HELPER_ALLOW_ROOT",
    "HELPER_PROBE_BIN",
    "HELPER_ALLOW_RESTART",
    "HELPER_MAX_FRAME_BYTES",
    "HELPER_REQUEST_TIMEOUT_S",
    "HELPER_SUBPROCESS_TIMEOUT_S",
    "HELPER_LOG_LEVEL",
)


@pytest.fixture
def valid_env(
    monkeypatch: pytest.MonkeyPatch, probe_stub: Path, short_dir: Path
) -> Iterator[str]:
    for name in MANAGED_ENV:
        monkeypatch.delenv(name, raising=False)
    socket_path = str(short_dir / "helper.sock")
    monkeypatch.setenv("HELPER_SOCKET_PATH", socket_path)
    monkeypatch.setenv("HELPER_ALLOWED_UID", str(os.getuid()))
    monkeypatch.setenv("HELPER_ALLOWED_GID", str(os.getgid()))
    monkeypatch.setenv("HELPER_PROBE_BIN", str(probe_stub))
    yield socket_path


def test_check_exits_zero_and_reports_summary(
    valid_env: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--check"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["service"] == "probe-helper"
    assert payload["phase"] == "T-34"
    assert payload["socket"]["path"] == valid_env
    assert payload["socket"]["mode"] == "0660"
    assert payload["peer"]["allowed_uid"] == os.getuid()
    assert payload["peer"]["allowed_gid"] == os.getgid()
    assert payload["peer"]["allow_root"] is True
    assert payload["probe"]["config_dir"] == CONFIG_DIR
    assert payload["probe"]["unit"] == PROBE_UNIT
    assert payload["actions"] == ["config.validate", "config.apply", "system.restart_probe", "ping"]
    assert payload["unsupported_actions"] == ["config.apply"]
    assert payload["restart_enabled"] is False


def test_check_does_not_create_the_socket(
    valid_env: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--check"]) == 0
    capsys.readouterr()
    assert not os.path.exists(valid_env)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("HELPER_SOCKET_PATH", "relative.sock"),
        ("HELPER_PROBE_BIN", "/nonexistent/probe"),
        ("HELPER_ALLOWED_UID", "probe-helper-no-such-user"),
        ("HELPER_ALLOWED_GID", "probe-helper-no-such-group"),
        ("HELPER_MAX_FRAME_BYTES", "10"),
        ("HELPER_ALLOW_RESTART", "maybe"),
        ("HELPER_LOG_LEVEL", "TRACE"),
        ("HELPER_REQUEST_TIMEOUT_S", "0"),
    ],
)
def test_check_rejects_bad_configuration(
    valid_env: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
    value: str,
) -> None:
    monkeypatch.setenv(name, value)
    assert main(["--check"]) == 2
    captured = capsys.readouterr()
    assert "error:" in captured.err
    assert captured.out == ""
    assert not os.path.exists(valid_env)


def test_check_rejects_missing_socket_directory(
    valid_env: str,
    monkeypatch: pytest.MonkeyPatch,
    short_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("HELPER_SOCKET_PATH", str(short_dir / "missing" / "helper.sock"))
    assert main(["--check"]) == 2
    assert "socket directory" in capsys.readouterr().err


def test_socket_path_override_beats_env(
    valid_env: str, short_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    override = str(short_dir / "other.sock")
    assert main(["--check", "--socket-path", override]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["socket"]["path"] == override
    assert not os.path.exists(override)


def test_settings_defaults_are_conservative() -> None:
    settings = Settings()
    assert settings.socket_path == SOCKET_PATH_DEFAULT
    assert settings.socket_mode == 0o660
    assert settings.allow_restart is False
    assert settings.config_dir == CONFIG_DIR
    assert settings.max_frame_bytes == 64 * 1024
    assert settings.request_timeout_s == 5.0
    assert settings.subprocess_timeout_s == 10.0


def test_from_env_parses_overrides(monkeypatch: pytest.MonkeyPatch, probe_stub: Path) -> None:
    for name in MANAGED_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HELPER_MAX_FRAME_BYTES", "2048")
    monkeypatch.setenv("HELPER_REQUEST_TIMEOUT_S", "1.5")
    monkeypatch.setenv("HELPER_SUBPROCESS_TIMEOUT_S", "20")
    monkeypatch.setenv("HELPER_ALLOW_ROOT", "0")
    monkeypatch.setenv("HELPER_LOG_LEVEL", "debug")
    monkeypatch.setenv("HELPER_PROBE_BIN", str(probe_stub))
    settings = Settings.from_env()
    assert settings.max_frame_bytes == 2048
    assert settings.request_timeout_s == 1.5
    assert settings.subprocess_timeout_s == 20.0
    assert settings.allow_root is False
    assert settings.log_level == "DEBUG"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("HELPER_ALLOW_RESTART", "2"),
        ("HELPER_MAX_FRAME_BYTES", "abc"),
        ("HELPER_MAX_FRAME_BYTES", "1048577"),
        ("HELPER_REQUEST_TIMEOUT_S", "nan"),
        ("HELPER_SUBPROCESS_TIMEOUT_S", "0.1"),
    ],
)
def test_from_env_rejects_invalid_values(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    for managed in MANAGED_ENV:
        monkeypatch.delenv(managed, raising=False)
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError):
        Settings.from_env()


def test_validate_rejects_unknown_config_dir() -> None:
    with pytest.raises(ConfigError):
        Settings(config_dir="/etc").validate()


def test_validate_rejects_overlong_socket_path() -> None:
    settings = Settings(socket_path="/run/" + "a" * 120 + ".sock")
    with pytest.raises(ConfigError):
        settings.validate()


def test_validate_rejects_missing_probe_binary(tmp_path: Path, short_dir: Path) -> None:
    settings = Settings(
        probe_bin=str(tmp_path / "missing-probe"),
        socket_path=str(short_dir / "h.sock"),
    )
    with pytest.raises(ConfigError):
        settings.validate()


def test_validate_rejects_non_executable_probe(tmp_path: Path, short_dir: Path) -> None:
    binary = tmp_path / "probe"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o644)
    settings = Settings(probe_bin=str(binary), socket_path=str(short_dir / "h.sock"))
    with pytest.raises(ConfigError) as excinfo:
        settings.validate()
    assert "not executable" in str(excinfo.value)


def test_validate_checks_systemctl_only_when_restart_is_enabled(
    short_dir: Path, probe_stub: Path
) -> None:
    settings = Settings(
        probe_bin=str(probe_stub),
        socket_path=str(short_dir / "h.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
        allow_restart=True,
    )
    if not os.access(SYSTEMCTL_BIN, os.X_OK):
        with pytest.raises(ConfigError):
            settings.validate()
    else:
        settings.validate()


def test_peer_policy_from_settings(short_dir: Path, probe_stub: Path) -> None:
    settings = Settings(
        probe_bin=str(probe_stub),
        socket_path=str(short_dir / "h.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
        allow_root=False,
    )
    policy = settings.peer_policy()
    assert policy == PeerPolicy(
        allowed_uid=resolve_uid(str(os.getuid())),
        allowed_gid=resolve_gid(str(os.getgid())),
        allow_root=False,
    )


def test_describe_marks_unsupported_actions(short_dir: Path, probe_stub: Path) -> None:
    settings = Settings(
        probe_bin=str(probe_stub),
        socket_path=str(short_dir / "h.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
    )
    payload = describe(settings, settings.peer_policy())
    assert payload["unsupported_actions"] == ["config.apply"]
    assert payload["limits"]["max_frame_bytes"] == 64 * 1024
    assert "token" not in json.dumps(payload).lower()
