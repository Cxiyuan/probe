"""配置写路径：草稿校验、原子 apply、备份/revision、回滚与锁。

全部用例跑在 tmp 目录里（构造参数覆盖 ``config_target``/``revisions_dir``/
``drafts_dir``/``lock_path``），不需要 root、不需要 probe、不动 ``/xbits``。
"""

from __future__ import annotations

import errno
import fcntl
import os
import re
import stat
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from probe_helper.configstore import (
    MAX_CONTENT_BYTES,
    ConfigStore,
    is_revision,
    sha256_hex,
)
from probe_helper.errors import (
    ApplyBusyError,
    ConfigInvalidError,
    InvalidContentError,
    InvalidParamsError,
    RevisionConflictError,
    UpstreamFailedError,
    UpstreamTimeoutError,
)
from tests.conftest import FakeRunner

OLD = b'{"capture":{"interface":"any"}}\n'
NEW = b'{"capture":{"interface":"eth0"}}\n'
THIRD = b'{"capture":{"interface":"eth1"}}\n'
CREATED_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


@dataclass(frozen=True)
class StorePaths:
    config_dir: Path
    target: Path
    revisions: Path
    drafts: Path
    lock: Path


class SnapshotRunner(FakeRunner):
    """在校验调用发生的瞬间把草稿读下来（证明文件确实先写、后用、最后删）。"""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.snapshots: list[tuple[bytes, int]] = []

    def __call__(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        if len(argv) >= 3:
            candidate = Path(argv[2])
            if candidate.is_file():
                mode = stat.S_IMODE(candidate.stat().st_mode)
                self.snapshots.append((candidate.read_bytes(), mode))
        return super().__call__(argv, timeout=timeout, env=env)


@pytest.fixture
def paths(tmp_path: Path) -> StorePaths:
    config_dir = tmp_path / "xbits" / "etc"
    config_dir.mkdir(parents=True)
    target = config_dir / "probe.json"
    target.write_bytes(OLD)
    return StorePaths(
        config_dir=config_dir,
        target=target,
        revisions=config_dir / ".revisions",
        drafts=tmp_path / "run" / "probe-helper" / "drafts",
        lock=tmp_path / "run" / "probe-helper" / "apply.lock",
    )


def build_store(
    paths: StorePaths, runner: FakeRunner, **overrides: Any
) -> ConfigStore:
    options: dict[str, Any] = {
        "probe_bin": "/opt/probe/bin/probe",
        "config_target": str(paths.target),
        "revisions_dir": str(paths.revisions),
        "drafts_dir": str(paths.drafts),
        "lock_path": str(paths.lock),
        "runner": runner,
    }
    options.update(overrides)
    return ConfigStore(**options)


def list_names(directory: Path) -> list[str]:
    return sorted(entry.name for entry in directory.iterdir())


# ---- config.validate_content ------------------------------------------------


def test_validate_content_writes_a_then_deletes_the_draft(paths: StorePaths) -> None:
    runner = SnapshotRunner()
    result = build_store(paths, runner).validate_content(NEW.decode())

    assert result == {"valid": True, "exit_code": 0, "stderr_tail": ""}
    assert runner.last_argv[0] == "/opt/probe/bin/probe"
    assert runner.last_argv[1] == "--check-config"
    draft = Path(runner.last_argv[2])
    assert draft.parent == paths.drafts
    assert draft.suffix == ".json"
    assert draft.name.startswith("draft-")
    # 草稿在子进程执行时存在、内容就是请求正文、权限 0600
    assert runner.snapshots == [(NEW, 0o600)]
    # 返回后草稿被删除，暂存目录为空且是 0700
    assert not draft.exists()
    assert list_names(paths.drafts) == []
    assert stat.S_IMODE(paths.drafts.stat().st_mode) == 0o700
    # 校验不会碰正式文件
    assert paths.target.read_bytes() == OLD


def test_validate_content_reports_exit_2_as_a_normal_result(paths: StorePaths) -> None:
    runner = FakeRunner(returncode=2, stderr=b'{"error":"bad config"}')
    result = build_store(paths, runner).validate_content(NEW.decode())
    assert result["valid"] is False
    assert result["exit_code"] == 2
    assert "bad config" in result["stderr_tail"]
    assert list_names(paths.drafts) == []


def test_validate_content_unexpected_exit_is_upstream_failed(paths: StorePaths) -> None:
    runner = FakeRunner(returncode=3, stderr=b"boom")
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, runner).validate_content(NEW.decode())
    assert excinfo.value.code == "upstream_failed"
    assert excinfo.value.status == 502
    assert "boom" in excinfo.value.message
    assert list_names(paths.drafts) == []


def test_validate_content_timeout_is_upstream_timeout(paths: StorePaths) -> None:
    runner = FakeRunner(raises=subprocess.TimeoutExpired(cmd="probe", timeout=10))
    with pytest.raises(UpstreamTimeoutError) as excinfo:
        build_store(paths, runner).validate_content(NEW.decode())
    assert excinfo.value.status == 504
    assert list_names(paths.drafts) == []


def test_validate_content_missing_binary_is_upstream_failed(paths: StorePaths) -> None:
    runner = FakeRunner(raises=FileNotFoundError(2, "No such file or directory"))
    with pytest.raises(UpstreamFailedError):
        build_store(paths, runner).validate_content(NEW.decode())
    assert list_names(paths.drafts) == []


@pytest.mark.parametrize(
    ("content", "code"),
    [
        ("", "invalid_content"),
        ("x" * (MAX_CONTENT_BYTES + 1), "invalid_content"),
        ("\ud800", "invalid_content"),
        (None, "invalid_params"),
        (b"{}", "invalid_params"),
        (123, "invalid_params"),
        (["{}"], "invalid_params"),
    ],
)
def test_validate_content_rejects_bad_content(paths: StorePaths, content: object, code: str) -> None:
    runner = FakeRunner()
    with pytest.raises(InvalidContentError if code == "invalid_content" else InvalidParamsError):
        build_store(paths, runner).validate_content(content)
    assert runner.calls == []
    assert not paths.drafts.exists()


def test_content_limit_counts_utf8_bytes_not_characters(paths: StorePaths) -> None:
    store = build_store(paths, FakeRunner())
    # 每个 'é' 是 2 字节：正好 1 MiB 合法，再多一个字符就超限。
    at_limit = "é" * (MAX_CONTENT_BYTES // 2)
    assert store.validate_content(at_limit)["valid"] is True
    with pytest.raises(InvalidContentError):
        store.validate_content(at_limit + "é")


# ---- config.apply -----------------------------------------------------------


def test_apply_validates_backs_up_and_replaces_atomically(paths: StorePaths) -> None:
    runner = SnapshotRunner()
    result = build_store(paths, runner).apply(NEW.decode())

    assert result["path"] == str(paths.target)
    assert result["revision"] == sha256_hex(NEW)
    assert result["previous_revision"] == sha256_hex(OLD)
    assert result["backup"] == str(paths.revisions / sha256_hex(OLD) / "probe.json")
    assert result["restarted"] is False

    assert paths.target.read_bytes() == NEW
    assert stat.S_IMODE(paths.target.stat().st_mode) == 0o640
    assert paths.target.stat().st_uid == os.getuid()

    backup = Path(str(result["backup"]))
    assert backup.read_bytes() == OLD
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert stat.S_IMODE(paths.revisions.stat().st_mode) == 0o700

    # 校验对象只能是草稿：绝不能拿正式文件去 --check-config（那校验的是旧内容）。
    assert runner.last_argv[1] == "--check-config"
    assert Path(runner.last_argv[2]).parent == paths.drafts
    assert runner.snapshots == [(NEW, 0o600)]
    # 目录里不留 tmp，也没有多余的中间态
    assert list_names(paths.config_dir) == [".revisions", "probe.json"]
    assert list_names(paths.revisions) == [sha256_hex(OLD)]


def test_apply_accepts_matching_expected_revision(paths: StorePaths) -> None:
    result = build_store(paths, FakeRunner()).apply(
        NEW.decode(), expected_revision=sha256_hex(OLD)
    )
    assert result["previous_revision"] == sha256_hex(OLD)
    assert paths.target.read_bytes() == NEW


def test_apply_rejects_stale_expected_revision(paths: StorePaths) -> None:
    runner = FakeRunner()
    with pytest.raises(RevisionConflictError) as excinfo:
        build_store(paths, runner).apply(NEW.decode(), expected_revision="a" * 64)
    assert excinfo.value.code == "revision_conflict"
    assert excinfo.value.status == 409
    assert ("a" * 64) in excinfo.value.message
    assert paths.target.read_bytes() == OLD
    assert runner.calls == []
    assert not paths.revisions.exists()


@pytest.mark.parametrize(
    "bad_revision",
    ["", "A" * 64, "a" * 63, "a" * 65, "g" * 64, 42, ["a" * 64]],
)
def test_apply_rejects_malformed_expected_revision(
    paths: StorePaths, bad_revision: object
) -> None:
    runner = FakeRunner()
    with pytest.raises(InvalidParamsError) as excinfo:
        build_store(paths, runner).apply(
            NEW.decode(), expected_revision=bad_revision
        )
    assert excinfo.value.status == 400
    assert paths.target.read_bytes() == OLD
    assert runner.calls == []


def test_apply_invalid_content_keeps_the_target_and_leaves_no_trace(paths: StorePaths) -> None:
    runner = FakeRunner(returncode=2, stderr=b'{"error":"unknown field \\"nope\\""}')
    with pytest.raises(ConfigInvalidError) as excinfo:
        build_store(paths, runner).apply(NEW.decode())

    assert excinfo.value.code == "config_invalid"
    assert excinfo.value.status == 422
    assert excinfo.value.exit_code == 2
    assert "unknown field" in excinfo.value.stderr_tail
    assert "unknown field" in excinfo.value.message
    assert paths.target.read_bytes() == OLD
    assert list_names(paths.config_dir) == ["probe.json"]
    assert list_names(paths.drafts) == []


def test_config_invalid_message_only_keeps_the_stderr_tail(paths: StorePaths) -> None:
    runner = FakeRunner(returncode=2, stderr=b"e" * 5000)
    with pytest.raises(ConfigInvalidError) as excinfo:
        build_store(paths, runner).apply(NEW.decode())
    assert len(excinfo.value.stderr_tail) == 4096
    assert len(excinfo.value.message) < 2048


def test_apply_upstream_failure_keeps_the_old_target(paths: StorePaths) -> None:
    runner = FakeRunner(raises=subprocess.TimeoutExpired(cmd="probe", timeout=10))
    with pytest.raises(UpstreamTimeoutError):
        build_store(paths, runner).apply(NEW.decode())
    assert paths.target.read_bytes() == OLD
    assert list_names(paths.config_dir) == ["probe.json"]
    assert list_names(paths.drafts) == []


def test_apply_failure_during_replace_cleans_tmp_and_backup(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_replace = os.replace

    def broken_replace(src: str, dst: str) -> None:
        # 只让正式目标的 replace 失败：备份写入仍然要成功，才能验证失败后的清理。
        if dst == str(paths.target):
            raise OSError(errno.EIO, "Input/output error")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, FakeRunner()).apply(NEW.decode())

    assert excinfo.value.status == 502
    assert paths.target.read_bytes() == OLD
    assert list_names(paths.config_dir) == [".revisions", "probe.json"]
    # 备份属于“本次新建”：replace 失败后必须被删掉，不能把半成品当成历史
    assert list_names(paths.revisions) == []
    assert list_names(paths.drafts) == []


def test_apply_failure_while_writing_the_backup_leaves_no_empty_revision(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_replace(_src: str, _dst: str) -> None:
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).apply(NEW.decode())

    assert paths.target.read_bytes() == OLD
    assert list_names(paths.config_dir) == [".revisions", "probe.json"]
    assert list_names(paths.revisions) == []


def test_apply_creates_a_missing_target_without_a_backup(paths: StorePaths) -> None:
    paths.target.unlink()
    result = build_store(paths, FakeRunner()).apply(NEW.decode())
    assert result["previous_revision"] == ""
    assert result["backup"] is None
    assert paths.target.read_bytes() == NEW
    assert stat.S_IMODE(paths.target.stat().st_mode) == 0o640
    assert not paths.revisions.exists()


def test_apply_refuses_a_symlinked_target(paths: StorePaths, tmp_path: Path) -> None:
    secret = tmp_path / "secret.json"
    secret.write_bytes(b'{"keep":true}\n')
    paths.target.unlink()
    paths.target.symlink_to(secret)

    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).apply(NEW.decode())

    assert secret.read_bytes() == b'{"keep":true}\n'
    assert paths.target.is_symlink()


def test_apply_refuses_a_directory_as_target(paths: StorePaths) -> None:
    paths.target.unlink()
    paths.target.mkdir()
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, FakeRunner()).apply(NEW.decode())
    assert "regular file" in excinfo.value.message


def test_apply_refuses_an_oversized_existing_target(paths: StorePaths) -> None:
    paths.target.write_bytes(b"x" * (MAX_CONTENT_BYTES + 1))
    runner = FakeRunner()
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, runner).apply(NEW.decode())
    assert "larger than" in excinfo.value.message
    assert runner.calls == []


def test_apply_refuses_when_revisions_dir_is_a_file(paths: StorePaths) -> None:
    paths.revisions.write_bytes(b"not a directory")
    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).apply(NEW.decode())
    assert paths.target.read_bytes() == OLD


def test_apply_chains_previous_revision_on_second_write(paths: StorePaths) -> None:
    store = build_store(paths, FakeRunner())
    first = store.apply(NEW.decode())
    second = store.apply(THIRD.decode())
    assert second["previous_revision"] == first["revision"]
    assert Path(str(second["backup"])).read_bytes() == NEW
    assert paths.target.read_bytes() == THIRD


def test_apply_chowns_to_the_configured_group_when_root(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    chowns: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "getegid", lambda: 0)
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))

    store = build_store(paths, FakeRunner(), config_uid=0, config_gid=4321)
    store.apply(NEW.decode())
    assert chowns == [(0, 4321)]
    # fchown 是系统调用替身，真实属主仍是当前用户
    assert paths.target.stat().st_uid == os.getuid()


def test_apply_skips_chown_when_not_root(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.geteuid() == 0:
        pytest.skip("running as root: the non-root branch is unreachable")
    chowns: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))

    store = build_store(paths, FakeRunner(), config_gid=4321)
    store.apply(NEW.decode())
    assert chowns == []


def test_apply_prunes_old_revisions_beyond_the_keep_limit(paths: StorePaths) -> None:
    paths.revisions.mkdir(parents=True)
    old_names = []
    for index in range(4):
        name = f"{index:064x}"
        directory = paths.revisions / name
        directory.mkdir()
        (directory / "probe.json").write_bytes(b"{}\n")
        os.utime(directory / "probe.json", (1_000_000 + index, 1_000_000 + index))
        old_names.append(name)

    store = build_store(paths, FakeRunner(), keep_revisions=3)
    store.apply(NEW.decode())

    listed = [str(item["revision"]) for item in store.revisions()["revisions"]]
    assert len(listed) == 3
    assert set(listed) == {old_names[-2], old_names[-1], sha256_hex(OLD)}


# ---- 锁 ---------------------------------------------------------------------


def test_apply_returns_apply_busy_when_the_lock_is_held(paths: StorePaths) -> None:
    paths.lock.parent.mkdir(parents=True)
    holder = os.open(paths.lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        runner = FakeRunner()
        with pytest.raises(ApplyBusyError) as excinfo:
            build_store(paths, runner, lock_timeout_s=0.0).apply(NEW.decode())
        assert excinfo.value.code == "apply_busy"
        assert excinfo.value.status == 409
        assert paths.target.read_bytes() == OLD
        assert runner.calls == []
    finally:
        os.close(holder)


def test_apply_lock_is_released_after_a_failed_validation(paths: StorePaths) -> None:
    runner = FakeRunner(returncode=2, stderr=b"bad")
    store = build_store(paths, runner, lock_timeout_s=0.0)
    with pytest.raises(ConfigInvalidError):
        store.apply(NEW.decode())
    runner.returncode = 0
    # 锁没泄漏：第二次调用能立刻拿到锁，而不是 409 apply_busy
    assert store.apply(NEW.decode())["revision"] == sha256_hex(NEW)


# ---- config.revisions -------------------------------------------------------


def test_revisions_without_a_revisions_dir_is_empty(paths: StorePaths) -> None:
    payload = build_store(paths, FakeRunner()).revisions()
    assert payload == {"revisions": [], "active": sha256_hex(OLD)}


def test_revisions_reports_empty_active_without_a_target(paths: StorePaths) -> None:
    paths.target.unlink()
    payload = build_store(paths, FakeRunner()).revisions()
    assert payload == {"revisions": [], "active": ""}


def test_revisions_are_sorted_by_created_at_desc(paths: StorePaths) -> None:
    paths.revisions.mkdir()
    names = ["1" * 64, "2" * 64, "3" * 64]
    for index, name in enumerate(names):
        directory = paths.revisions / name
        directory.mkdir()
        (directory / "probe.json").write_bytes(b"x" * index)
        stamp = 1_700_000_000 + index
        os.utime(directory / "probe.json", (stamp, stamp))

    payload = build_store(paths, FakeRunner()).revisions()
    entries = payload["revisions"]
    assert isinstance(entries, list)
    assert [item["revision"] for item in entries] == list(reversed(names))
    assert [item["size"] for item in entries] == [2, 1, 0]
    for item in entries:
        assert CREATED_AT.match(str(item["created_at"]))
    # 契约：不返回任何配置正文
    assert "content" not in str(payload)


def test_revisions_ignore_non_revision_entries(paths: StorePaths) -> None:
    paths.revisions.mkdir(parents=True)
    (paths.revisions / "not-a-revision").mkdir()
    (paths.revisions / "not-a-revision" / "probe.json").write_bytes(b"{}")
    (paths.revisions / "README").write_text("hello", encoding="utf-8")
    (paths.revisions / ("0" * 63)).mkdir()
    (paths.revisions / ("0" * 63) / "probe.json").write_bytes(b"{}")

    valid = "b" * 64
    (paths.revisions / valid).mkdir()
    (paths.revisions / valid / "probe.json").write_bytes(b"{}\n")

    shadowed = "c" * 64
    (paths.revisions / shadowed).mkdir()
    (paths.revisions / shadowed / "probe.json").symlink_to(paths.target)

    payload = build_store(paths, FakeRunner()).revisions()
    assert [item["revision"] for item in payload["revisions"]] == [valid]
    assert payload["active"] == sha256_hex(OLD)


# ---- config.rollback --------------------------------------------------------


def test_rollback_restores_the_backup_and_records_a_new_revision(paths: StorePaths) -> None:
    store = build_store(paths, FakeRunner())
    store.apply(NEW.decode())
    second = store.apply(THIRD.decode())

    result = store.rollback(sha256_hex(OLD))

    assert result["rolled_back_from"] == sha256_hex(OLD)
    assert result["revision"] == sha256_hex(OLD)
    assert result["previous_revision"] == second["revision"]
    assert paths.target.read_bytes() == OLD
    # 回滚本身又备份了回滚前的内容 → 三个 revision 都在
    listed = {str(item["revision"]) for item in store.revisions()["revisions"]}
    assert listed == {sha256_hex(OLD), sha256_hex(NEW), sha256_hex(THIRD)}


def test_rollback_rejects_malformed_revision(paths: StorePaths) -> None:
    runner = FakeRunner()
    store = build_store(paths, runner)
    for bad in ("", "UPPER", "z" * 64, "1" * 63, 42):
        with pytest.raises(InvalidParamsError):
            store.rollback(bad)
    assert runner.calls == []
    assert paths.target.read_bytes() == OLD


def test_rollback_unknown_revision_is_400(paths: StorePaths) -> None:
    runner = FakeRunner()
    with pytest.raises(InvalidParamsError) as excinfo:
        build_store(paths, runner).rollback("d" * 64)
    assert excinfo.value.status == 400
    assert "unknown revision" in excinfo.value.message
    assert paths.target.read_bytes() == OLD
    assert runner.calls == []


def test_rollback_refuses_a_symlinked_backup(paths: StorePaths) -> None:
    paths.revisions.mkdir(parents=True)
    name = "e" * 64
    directory = paths.revisions / name
    directory.mkdir()
    (directory / "probe.json").symlink_to(paths.target)

    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).rollback(name)
    assert paths.target.read_bytes() == OLD


# ---- 启动期目录 -------------------------------------------------------------


def test_ensure_runtime_dirs_creates_private_staging(paths: StorePaths) -> None:
    store = build_store(paths, FakeRunner())
    store.ensure_runtime_dirs()
    assert stat.S_IMODE(paths.drafts.stat().st_mode) == 0o700
    assert paths.lock.parent.is_dir()
    assert not paths.lock.exists()
    assert not paths.revisions.exists()


def test_ensure_runtime_dirs_rejects_a_file_in_the_way(paths: StorePaths) -> None:
    paths.drafts.parent.mkdir(parents=True)
    paths.drafts.write_bytes(b"not a directory")
    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).ensure_runtime_dirs()


# ---- revision 判定 ----------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("a" * 64, True),
        ("0123456789abcdef" * 4, True),
        ("A" * 64, False),
        ("a" * 63, False),
        ("a" * 65, False),
        ("g" * 64, False),
        (None, False),
        (42, False),
    ],
)
def test_is_revision(value: object, expected: bool) -> None:
    assert is_revision(value) is expected
