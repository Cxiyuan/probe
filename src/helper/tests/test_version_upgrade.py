"""版本清单与升级骨架（T-41）：只读版本查询 + `upgrade.probe` 的参数/路径/501 契约。

本文件**不执行**任何真实替换：`upgrade.probe` 本期在完成只读校验后固定 501，
用例只断言“校验通过/被拒绝”的判断与错误码，以及“没有子进程、没有写盘”。
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from probe_helper import __version__
from probe_helper.actions import MAX_PROBE_VERSION_CHARS, REGISTRY, SPECS, Actions
from probe_helper.errors import InvalidParamsError, PathNotAllowedError, UnsupportedError
from probe_helper.settings import MAX_ARTIFACT_BYTES, UPDATES_DIR
from probe_helper.upgrade import (
    resolve_artifact_path,
    validate_artifact_shape,
    validate_artifact_size,
    validate_sha256,
)
from tests.conftest import FakeRunner

PROBE_BIN = "/opt/probe/bin/probe"
SOCKET_PATH = "/run/probe-helper.sock"
ARTIFACT_NAME = "probe-0.2.0-linux-amd64"
ARTIFACT_BYTES = b"\x7fELF fake probe binary\n"


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_actions(
    runner: FakeRunner,
    *,
    allow_upgrade: bool = False,
    updates_dir: Path | None = None,
    **overrides: Any,
) -> Actions:
    options: dict[str, Any] = {
        "probe_bin": PROBE_BIN,
        "socket_path": SOCKET_PATH,
        "allow_upgrade": allow_upgrade,
        "updates_dir": str(updates_dir) if updates_dir is not None else UPDATES_DIR,
        "runner": runner,
    }
    options.update(overrides)
    return Actions(**options)


@pytest.fixture
def updates_dir(tmp_path: Path) -> Path:
    """`/var/lib/probe-helper/updates` 的测试替身。"""

    directory = tmp_path / "probe-helper" / "updates"
    directory.mkdir(parents=True)
    return directory


def write_artifact(
    updates_dir: Path,
    *,
    name: str = ARTIFACT_NAME,
    data: bytes = ARTIFACT_BYTES,
) -> Path:
    artifact = updates_dir / name
    artifact.write_bytes(data)
    return artifact


def upgrade_params(artifact: Path, *, sha256: str | None = None, **extra: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
        "artifact_path": str(artifact),
        "sha256": sha256_of(ARTIFACT_BYTES) if sha256 is None else sha256,
    }
    params.update(extra)
    return params


# ---- version（只读版本清单） ------------------------------------------------


def test_version_reports_the_full_inventory(runner: FakeRunner) -> None:
    runner.stdout = b"probe 0.2.1 (contract v1)\n"
    result = make_actions(runner).invoke("version", {})

    assert set(result) == {
        "helper_version",
        "probe_bin",
        "probe_version",
        "probe_error",
        "socket",
        "actions",
        "upgrade_enabled",
    }
    assert result["helper_version"] == __version__
    assert result["probe_bin"] == PROBE_BIN
    assert result["probe_version"] == "probe 0.2.1 (contract v1)"
    assert result["probe_error"] is None
    assert result["socket"] == SOCKET_PATH
    assert result["actions"] == [spec.name for spec in SPECS]
    assert result["upgrade_enabled"] is False


def test_version_uses_the_fixed_probe_argv(runner: FakeRunner) -> None:
    make_actions(runner).invoke("version", {})
    assert len(runner.calls) == 1
    assert runner.calls[0].argv == [PROBE_BIN, "--version"]
    assert runner.calls[0].timeout == 10.0
    # 子进程环境仍是白名单（PATH + PROBE_API_TOKEN），不继承 helper 的整套 env。
    assert set(runner.calls[0].env or {}) <= {"PATH", "PROBE_API_TOKEN"}
    assert "PATH" in (runner.calls[0].env or {})


def test_version_reports_the_upgrade_switch(runner: FakeRunner) -> None:
    result = make_actions(runner, allow_upgrade=True).invoke("version", {})
    assert result["upgrade_enabled"] is True


def test_version_keeps_only_the_first_stdout_line(runner: FakeRunner) -> None:
    runner.stdout = b"\nprobe 1.0.0\nwarning: later line\n"
    assert make_actions(runner).invoke("version", {})["probe_version"] == "probe 1.0.0"


def test_version_truncates_a_long_version_string(runner: FakeRunner) -> None:
    runner.stdout = b"x" * 500 + b"\n"
    version = make_actions(runner).invoke("version", {})["probe_version"]
    assert version is not None
    assert len(version) == MAX_PROBE_VERSION_CHARS


def test_version_reports_a_probe_failure_without_failing_the_action(
    runner: FakeRunner,
) -> None:
    runner.returncode = 2
    runner.stderr = b'{"error":"unknown flag"}\nPROBE_API_TOKEN=deadbeef\n'
    result = make_actions(runner).invoke("version", {})

    assert result["probe_version"] is None
    error = result["probe_error"]
    assert error is not None
    assert error["code"] == "upstream_failed"
    assert "unknown flag" in error["message"]
    # stderr 只回掩码后的尾部：token 行整行替换。
    assert "deadbeef" not in json.dumps(result)


def test_version_reports_a_timeout_without_failing_the_action(runner: FakeRunner) -> None:
    runner.raises = subprocess.TimeoutExpired(cmd=PROBE_BIN, timeout=10)
    result = make_actions(runner).invoke("version", {})

    assert result["probe_version"] is None
    assert result["probe_error"] is not None
    assert result["probe_error"]["code"] == "upstream_timeout"


def test_version_reports_a_missing_binary(runner: FakeRunner) -> None:
    runner.raises = FileNotFoundError(2, "No such file or directory")
    result = make_actions(runner).invoke("version", {})

    assert result["probe_version"] is None
    assert result["probe_error"] is not None
    assert result["probe_error"]["code"] == "upstream_failed"
    assert "executable not found" in result["probe_error"]["message"]


def test_version_reports_empty_output(runner: FakeRunner) -> None:
    runner.stdout = b""
    result = make_actions(runner).invoke("version", {})

    assert result["probe_version"] is None
    assert result["probe_error"] is not None
    assert "no output" in result["probe_error"]["message"]


def test_version_takes_no_params(runner: FakeRunner) -> None:
    with pytest.raises(InvalidParamsError):
        make_actions(runner).invoke("version", {"verbose": True})
    assert runner.calls == []


# ---- upgrade.probe：登记与开关 ----------------------------------------------


def test_upgrade_spec_is_registered_with_a_closed_param_set() -> None:
    spec = REGISTRY["upgrade.probe"]
    assert spec.params == frozenset({"artifact_path", "sha256", "restart"})
    assert spec.required == frozenset({"artifact_path", "sha256"})
    assert spec.optional == frozenset({"restart"})
    # 本期不实现：--check 会把它列进 unsupported_actions。
    assert spec.implemented is False


def test_upgrade_is_disabled_by_default(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(UnsupportedError) as excinfo:
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact)
        )
    assert excinfo.value.code == "unsupported"
    assert excinfo.value.status == 501
    assert "HELPER_ALLOW_UPGRADE" in excinfo.value.message
    assert runner.calls == []


def test_upgrade_checks_the_switch_before_touching_the_filesystem(
    runner: FakeRunner, updates_dir: Path
) -> None:
    # 形态合法但路径在 updates 之外：开关关闭时仍然 501（不做 realpath/stat），
    # 这样“某个 artifact 在不在”不会成为未开放动作的探测面。
    with pytest.raises(UnsupportedError) as excinfo:
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", {"artifact_path": "/etc/shadow", "sha256": "a" * 64}
        )
    assert excinfo.value.status == 501


def test_upgrade_validates_then_returns_501(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    actions = make_actions(runner, allow_upgrade=True, updates_dir=updates_dir)
    with pytest.raises(UnsupportedError) as excinfo:
        actions.invoke("upgrade.probe", upgrade_params(artifact))

    assert excinfo.value.code == "unsupported"
    assert excinfo.value.status == 501
    assert "not implemented" in excinfo.value.message
    assert "nothing was written" in excinfo.value.message
    assert sha256_of(ARTIFACT_BYTES) in excinfo.value.message
    # 没有任何子进程：不覆盖 probe、不 systemctl。
    assert runner.calls == []
    # 只读：updates 目录不变，也没有生成 releases 目录。
    assert [entry.name for entry in updates_dir.iterdir()] == [ARTIFACT_NAME]
    assert not (updates_dir.parent / "releases").exists()


def test_upgrade_restart_does_not_reach_systemctl(
    runner: FakeRunner, updates_dir: Path
) -> None:
    artifact = write_artifact(updates_dir)
    actions = make_actions(
        runner, allow_upgrade=True, allow_restart=True, updates_dir=updates_dir
    )
    with pytest.raises(UnsupportedError):
        actions.invoke("upgrade.probe", upgrade_params(artifact, restart=True))
    assert runner.calls == []


# ---- upgrade.probe：入参形态（纯内存校验，先于开关） -------------------------


@pytest.mark.parametrize(
    "sha256",
    [
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        "a" * 63 + "Z",
        "",
        "  " + "a" * 64,
        "a" * 64 + "\n",
    ],
)
def test_upgrade_rejects_bad_sha256_before_the_switch(
    runner: FakeRunner, updates_dir: Path, sha256: str
) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(InvalidParamsError) as excinfo:
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact, sha256=sha256)
        )
    assert excinfo.value.code == "invalid_params"
    assert excinfo.value.status == 400
    assert runner.calls == []


@pytest.mark.parametrize("sha256", [123, None, True, ["a" * 64], {"digest": "a" * 64}])
def test_upgrade_rejects_non_string_sha256(
    runner: FakeRunner, updates_dir: Path, sha256: object
) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(InvalidParamsError):
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", {"artifact_path": str(artifact), "sha256": sha256}
        )


@pytest.mark.parametrize(
    "raw",
    [
        "relative/artifact",
        "../updates/artifact",
        "/var/lib/probe-helper/updates/../updates/probe",
        "/var/lib/probe-helper/updates/probe\n",
        "/var/lib/probe-helper/updates/probe\x00",
    ],
)
def test_upgrade_rejects_bad_artifact_path_shape_before_the_switch(
    runner: FakeRunner, updates_dir: Path, raw: str
) -> None:
    with pytest.raises(PathNotAllowedError) as excinfo:
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", {"artifact_path": raw, "sha256": "a" * 64}
        )
    assert excinfo.value.code == "path_not_allowed"
    assert excinfo.value.status == 400


@pytest.mark.parametrize("raw", [123, None, "", "/var/lib/probe-helper/updates/" + "a" * 5000])
def test_upgrade_rejects_non_string_and_overlong_artifact_path(
    runner: FakeRunner, updates_dir: Path, raw: object
) -> None:
    with pytest.raises(InvalidParamsError):
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", {"artifact_path": raw, "sha256": "a" * 64}
        )


@pytest.mark.parametrize("restart", [1, 0, "true", "false", None, [], {}])
def test_upgrade_restart_must_be_a_boolean(
    runner: FakeRunner, updates_dir: Path, restart: object
) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(InvalidParamsError):
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact, restart=restart)
        )
    assert runner.calls == []


def test_upgrade_rejects_unknown_params(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(InvalidParamsError):
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact, unit="probe.service")
        )
    assert runner.calls == []


def test_upgrade_requires_both_required_params(runner: FakeRunner, updates_dir: Path) -> None:
    actions = make_actions(runner, allow_upgrade=True, updates_dir=updates_dir)
    with pytest.raises(InvalidParamsError):
        actions.invoke("upgrade.probe", {"sha256": "a" * 64})
    with pytest.raises(InvalidParamsError):
        actions.invoke("upgrade.probe", {"artifact_path": str(updates_dir / "x")})


# ---- upgrade.probe：路径与大小（开关打开后） ---------------------------------


def test_upgrade_rejects_a_path_outside_the_updates_dir(
    runner: FakeRunner, updates_dir: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "elsewhere" / ARTIFACT_NAME
    outside.parent.mkdir()
    outside.write_bytes(ARTIFACT_BYTES)
    with pytest.raises(PathNotAllowedError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(outside)
        )
    assert "inside" in excinfo.value.message


def test_upgrade_rejects_a_symlink_that_escapes_the_updates_dir(
    runner: FakeRunner, updates_dir: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.bin"
    outside.write_bytes(ARTIFACT_BYTES)
    escape = updates_dir / "escape.bin"
    escape.symlink_to(outside)
    with pytest.raises(PathNotAllowedError):
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(escape)
        )


def test_upgrade_rejects_a_symlink_inside_the_updates_dir(
    runner: FakeRunner, updates_dir: Path
) -> None:
    artifact = write_artifact(updates_dir)
    alias = updates_dir / "latest.bin"
    alias.symlink_to(artifact)
    with pytest.raises(PathNotAllowedError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(alias)
        )
    assert "symlink" in excinfo.value.message


def test_upgrade_rejects_a_directory(runner: FakeRunner, updates_dir: Path) -> None:
    folder = updates_dir / "artifact.bin"
    folder.mkdir()
    with pytest.raises(PathNotAllowedError):
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(folder)
        )


def test_upgrade_rejects_a_missing_artifact(runner: FakeRunner, updates_dir: Path) -> None:
    missing = updates_dir / "missing.bin"
    with pytest.raises(PathNotAllowedError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(missing)
        )
    assert "does not exist" in excinfo.value.message


def test_upgrade_rejects_the_updates_dir_itself(runner: FakeRunner, updates_dir: Path) -> None:
    with pytest.raises(PathNotAllowedError):
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe",
            {"artifact_path": str(updates_dir), "sha256": "a" * 64},
        )


def test_upgrade_rejects_an_empty_artifact(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir, data=b"")
    with pytest.raises(InvalidParamsError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", {"artifact_path": str(artifact), "sha256": "a" * 64}
        )
    assert "empty" in excinfo.value.message


def test_upgrade_rejects_an_oversized_artifact(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = updates_dir / "huge.bin"
    artifact.write_bytes(b"x")
    os.truncate(artifact, MAX_ARTIFACT_BYTES + 1)
    with pytest.raises(InvalidParamsError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact)
        )
    assert str(MAX_ARTIFACT_BYTES) in excinfo.value.message


def test_upgrade_accepts_an_artifact_at_the_size_limit(
    runner: FakeRunner, updates_dir: Path
) -> None:
    # 稀疏文件：只验证 stat 的大小边界，不真的写 64 MiB。
    artifact = updates_dir / "limit.bin"
    artifact.write_bytes(b"x")
    os.truncate(artifact, MAX_ARTIFACT_BYTES)
    with pytest.raises(UnsupportedError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact)
        )
    assert excinfo.value.status == 501


def test_upgrade_size_limit_is_injectable(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(InvalidParamsError):
        make_actions(
            runner, allow_upgrade=True, updates_dir=updates_dir, max_artifact_bytes=4
        ).invoke("upgrade.probe", upgrade_params(artifact))


# ---- upgrade 校验函数（直接单测，便于锁定契约） -----------------------------


def test_validate_sha256_accepts_only_64_lowercase_hex() -> None:
    assert validate_sha256("0" * 64) == "0" * 64
    assert validate_sha256("f" * 64) == "f" * 64
    for bad in ("a" * 63, "a" * 65, "A" * 64, "z" * 64, ""):
        with pytest.raises(InvalidParamsError):
            validate_sha256(bad)
    with pytest.raises(InvalidParamsError):
        validate_sha256(0)


def test_validate_artifact_shape_only_checks_the_string() -> None:
    raw = "/var/lib/probe-helper/updates/probe.bin"
    assert validate_artifact_shape(raw) == raw
    # 纯内存：文件不存在也不影响形态校验。
    assert validate_artifact_shape(str(Path(UPDATES_DIR) / "missing.bin"))


def test_resolve_artifact_path_requires_the_real_file(updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    real = resolve_artifact_path(str(artifact), base=str(updates_dir))
    assert real == os.path.realpath(artifact)
    assert validate_artifact_size(real) == len(ARTIFACT_BYTES)
