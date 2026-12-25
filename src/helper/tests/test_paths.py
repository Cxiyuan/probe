"""路径校验：`/xbits/etc` 白名单、`..`、符号链接越界、后缀与存在性。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from probe_helper.actions import InvalidParamsError, PathNotAllowedError, validate_config_path


def test_accepts_existing_json_inside_base(config_dir: Path) -> None:
    target = config_dir / "probe.json"
    assert validate_config_path(str(target), base=str(config_dir)) == os.path.realpath(target)


def test_accepts_nested_json_inside_base(config_dir: Path) -> None:
    nested = config_dir / "drafts"
    nested.mkdir()
    target = nested / "draft.json"
    target.write_text("{}", encoding="utf-8")
    assert validate_config_path(str(target), base=str(config_dir)) == os.path.realpath(target)


def test_accepts_symlink_that_stays_inside_base(config_dir: Path) -> None:
    target = config_dir / "probe.json"
    alias = config_dir / "alias.json"
    alias.symlink_to(target)
    assert validate_config_path(str(alias), base=str(config_dir)) == os.path.realpath(target)


def test_rejects_dotdot_segments(config_dir: Path) -> None:
    escaping = f"{config_dir}/../etc/probe.json"
    with pytest.raises(PathNotAllowedError):
        validate_config_path(escaping, base=str(config_dir))


def test_rejects_symlink_escape(config_dir: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    escape = config_dir / "escape.json"
    escape.symlink_to(outside)
    with pytest.raises(PathNotAllowedError):
        validate_config_path(str(escape), base=str(config_dir))


def test_rejects_symlink_to_non_json_inside_base(config_dir: Path) -> None:
    secret = config_dir / "probe.conf"
    secret.write_text("x", encoding="utf-8")
    link = config_dir / "disguised.json"
    link.symlink_to(secret)
    with pytest.raises(PathNotAllowedError):
        validate_config_path(str(link), base=str(config_dir))


def test_rejects_non_json_suffix(config_dir: Path) -> None:
    conf = config_dir / "probe.conf"
    conf.write_text("{}", encoding="utf-8")
    with pytest.raises(PathNotAllowedError):
        validate_config_path(str(conf), base=str(config_dir))


def test_rejects_path_outside_base(tmp_path: Path, config_dir: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    with pytest.raises(PathNotAllowedError):
        validate_config_path(str(outside), base=str(config_dir))


def test_rejects_missing_file(config_dir: Path) -> None:
    with pytest.raises(PathNotAllowedError):
        validate_config_path(str(config_dir / "missing.json"), base=str(config_dir))


def test_rejects_directory_target(config_dir: Path) -> None:
    folder = config_dir / "folder.json"
    folder.mkdir()
    with pytest.raises(PathNotAllowedError):
        validate_config_path(str(folder), base=str(config_dir))


def test_rejects_base_directory_itself(config_dir: Path) -> None:
    with pytest.raises(PathNotAllowedError):
        validate_config_path(str(config_dir), base=str(config_dir))


def test_rejects_relative_path(config_dir: Path) -> None:
    with pytest.raises(PathNotAllowedError):
        validate_config_path("probe.json", base=str(config_dir))


def test_rejects_control_characters(config_dir: Path) -> None:
    with pytest.raises(PathNotAllowedError):
        validate_config_path(f"{config_dir}/probe\x00.json", base=str(config_dir))
    with pytest.raises(PathNotAllowedError):
        validate_config_path(f"{config_dir}/probe\n.json", base=str(config_dir))


def test_rejects_non_string_and_empty() -> None:
    with pytest.raises(InvalidParamsError):
        validate_config_path(123, base="/xbits/etc")
    with pytest.raises(InvalidParamsError):
        validate_config_path("", base="/xbits/etc")


def test_rejects_overlong_path() -> None:
    with pytest.raises(InvalidParamsError):
        validate_config_path("/xbits/etc/" + "a" * 5000 + ".json", base="/xbits/etc")


def test_rejects_symlink_loop(config_dir: Path) -> None:
    loop = config_dir / "loop.json"
    loop.symlink_to(loop)
    with pytest.raises(PathNotAllowedError):
        validate_config_path(str(loop), base=str(config_dir))


def test_default_base_is_xbits_etc() -> None:
    # 契约常量：不传 base 时白名单目录就是 /xbits/etc，与部署文档一致。
    with pytest.raises(PathNotAllowedError):
        validate_config_path("/tmp/not-in-xbits.json")
