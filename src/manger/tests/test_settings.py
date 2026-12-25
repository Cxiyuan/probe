"""配置：解析、校验、Host 白名单、--check 不建库。"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from manger.__main__ import main
from manger.settings import (
    ConfigError,
    Settings,
    host_header_allowed,
    is_loopback_host,
    origin_allowed,
)


def test_is_loopback_host() -> None:
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("127.1.2.3")
    assert is_loopback_host("::1")
    assert is_loopback_host("[::1]")
    assert is_loopback_host("localhost")
    assert not is_loopback_host("0.0.0.0")
    assert not is_loopback_host("example.com")
    assert not is_loopback_host("")


def test_host_header_allowed() -> None:
    allowed = ("127.0.0.1", "localhost", "::1")
    assert host_header_allowed("127.0.0.1:8080", allowed)
    assert host_header_allowed("[::1]:8080", allowed)
    assert host_header_allowed("localhost", allowed)
    assert not host_header_allowed("evil.example:8080", allowed)
    assert not host_header_allowed("[::1", allowed)
    assert not host_header_allowed("", allowed)


def test_from_env_parses_values() -> None:
    settings = Settings.from_env(
        {
            "MANGER_PORT": "9099",
            "MANGER_ENABLE_SAMPLER": "off",
            "MANGER_SAMPLE_INTERVAL_S": "2.5",
            "MANGER_ALLOWED_HOSTS": "127.0.0.1, localhost",
            "MANGER_COOKIE_SECURE": "true",
            "MANGER_TRUST_PROXY": "yes",
            "MANGER_PROBE_MAX_CONCURRENCY": "6",
            "MANGER_LOG_STREAM_MAX": "8",
            "MANGER_SAMPLE_PERSIST_RETENTION_S": "7200",
            "MANGER_PROBE_TOKEN": "x" * 32,
        }
    )
    assert settings.host == "127.0.0.1"
    assert settings.port == 9099
    assert settings.enable_sampler is False
    assert settings.sample_interval_s == 2.5
    assert settings.allowed_hosts == ("127.0.0.1", "localhost")
    assert settings.cookie_secure is True
    assert settings.trust_proxy is True
    assert settings.probe_max_concurrency == 6
    assert settings.log_stream_max == 8
    assert settings.sample_persist_retention_s == 7200
    assert settings.probe_token == "x" * 32


def test_from_env_defaults() -> None:
    assert Settings.from_env({}) == Settings()


@pytest.mark.parametrize("key", ["MANGER_PORT", "MANGER_SESSION_TTL_S"])
def test_from_env_rejects_bad_int(key: str) -> None:
    with pytest.raises(ConfigError):
        Settings.from_env({key: "eighty"})


def test_from_env_rejects_bad_bool() -> None:
    with pytest.raises(ConfigError):
        Settings.from_env({"MANGER_ENABLE_SAMPLER": "maybe"})


def test_from_env_parses_helper_socket() -> None:
    settings = Settings.from_env(
        {
            "MANGER_HELPER_SOCKET": "/run/other-helper.sock",
            "MANGER_HELPER_TIMEOUT_S": "3.5",
        }
    )
    assert settings.helper_socket == "/run/other-helper.sock"
    assert settings.helper_timeout_s == 3.5


def test_validate_helper_socket() -> None:
    Settings().validate()
    for socket_path in ("run/probe-helper.sock", "/run/" + "x" * 100):
        with pytest.raises(ConfigError):
            replace(Settings(), helper_socket=socket_path).validate()
    for timeout in (0.0, -1.0, 61.0):
        with pytest.raises(ConfigError):
            replace(Settings(), helper_timeout_s=timeout).validate()


def test_validate_accepts_defaults() -> None:
    Settings().validate()


def test_validate_rejects_non_loopback_host() -> None:
    with pytest.raises(ConfigError):
        replace(Settings(), host="0.0.0.0").validate()


def test_validate_rejects_non_loopback_probe_url() -> None:
    with pytest.raises(ConfigError):
        replace(Settings(), probe_url="http://192.168.1.10:8787").validate()


def test_validate_rejects_bad_probe_url_scheme() -> None:
    with pytest.raises(ConfigError):
        replace(Settings(), probe_url="ftp://127.0.0.1:8787").validate()


def test_validate_rejects_bad_port() -> None:
    with pytest.raises(ConfigError):
        replace(Settings(), port=0).validate()


def test_validate_rejects_short_session_ttl() -> None:
    with pytest.raises(ConfigError):
        replace(Settings(), session_ttl_s=10).validate()


def test_validate_rejects_retention_below_interval() -> None:
    with pytest.raises(ConfigError):
        replace(Settings(), sample_interval_s=10.0, sample_retention_s=5).validate()


def test_validate_rejects_weak_min_password() -> None:
    with pytest.raises(ConfigError):
        replace(Settings(), min_password_len=4).validate()


def test_validate_probe_token() -> None:
    assert Settings().probe_token == ""
    replace(Settings(), probe_token="x" * 32).validate()
    for token in (
        "short",
        "0123456789abcde ",
        "x" * 513,
        "x" * 16 + "\u00e9",
    ):
        with pytest.raises(ConfigError):
            replace(Settings(), probe_token=token).validate()


def test_validate_rejects_persist_retention_below_memory() -> None:
    with pytest.raises(ConfigError):
        replace(Settings(), sample_persist_retention_s=60).validate()
    with pytest.raises(ConfigError):
        replace(Settings(), sample_persist_retention_s=8 * 86400).validate()


def test_validate_rejects_bad_probe_concurrency() -> None:
    with pytest.raises(ConfigError):
        replace(Settings(), probe_max_concurrency=0).validate()
    with pytest.raises(ConfigError):
        replace(Settings(), probe_max_concurrency=33).validate()


def test_log_stream_max_default() -> None:
    # SSE 并发名额默认 4：1 够用但太紧（日志页 + 第二个标签页），太大等于没限。
    assert Settings().log_stream_max == 4
    Settings().validate()


def test_validate_rejects_bad_log_stream_max() -> None:
    for value in (0, 33, -1):
        with pytest.raises(ConfigError):
            replace(Settings(), log_stream_max=value).validate()
    for value in (1, 32):
        replace(Settings(), log_stream_max=value).validate()


def test_origin_allowed() -> None:
    allowed = ("127.0.0.1", "localhost", "::1")
    assert origin_allowed("http://127.0.0.1:8080", allowed)
    assert origin_allowed("https://localhost", allowed)
    assert not origin_allowed("http://evil.example", allowed)
    assert not origin_allowed("null", allowed)
    assert not origin_allowed("", allowed)


def test_with_overrides() -> None:
    settings = Settings().with_overrides(host="127.0.0.1", port=8181)
    assert settings.port == 8181
    assert Settings().with_overrides() == Settings()


def test_check_mode_does_not_touch_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "nested" / "manger.db"
    monkeypatch.setenv("MANGER_DB_PATH", str(db_path))
    monkeypatch.delenv("MANGER_ADMIN_PASSWORD", raising=False)

    assert main(["--check"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["host"] == "127.0.0.1"
    assert payload["phase"] == "P0"
    assert payload["db_path"] == str(db_path)
    assert payload["helper"] == {
        "socket": "/run/probe-helper.sock",
        "timeout_s": 10.0,
    }
    assert payload["sampler"]["persist_retention_s"] == 86400
    assert payload["probe"]["auth"] == "none"
    assert payload["logs"] == {"limit_max": 500, "stream_max": 4}
    assert not db_path.exists()
    assert not db_path.parent.exists()


def test_check_mode_never_prints_probe_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    token = "x" * 32
    monkeypatch.setenv("MANGER_PROBE_TOKEN", token)
    assert main(["--check"]) == 0
    out = capsys.readouterr().out
    assert token not in out
    assert json.loads(out)["probe"]["auth"] == "bearer"


def test_check_mode_reports_invalid_config(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MANGER_HOST", "0.0.0.0")
    assert main(["--check"]) == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("error:")
    assert captured.out == ""


def test_check_mode_rejects_non_loopback_port_override(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("MANGER_ADMIN_PASSWORD", raising=False)
    assert main(["--check", "--port", "0"]) == 2
    assert "error:" in capsys.readouterr().err
