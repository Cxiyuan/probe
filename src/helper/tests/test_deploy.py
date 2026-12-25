"""部署产物的静态守卫（QA S1/S2）：升级 drop-in、主单元写权限、allowlist 文档。

这些用例不需要 root、不需要 systemd：只断言“随仓库发布的文件”与“验收脚本/清单”
里存在正确的约束。真机上的 `systemctl show` 由 `deploy/verify-helper.sh` 验收。
"""

from __future__ import annotations

import re
from pathlib import Path

DEPLOY_DIR = Path(__file__).resolve().parents[1] / "deploy"
HELPER_DIR = DEPLOY_DIR.parent
UNIT = DEPLOY_DIR / "probe-helper.service"
DROPIN = DEPLOY_DIR / "probe-helper-upgrade.conf"
VERIFY = DEPLOY_DIR / "verify-helper.sh"
ACCEPTANCE = HELPER_DIR / "ACCEPTANCE.md"
DESIGN = HELPER_DIR / "DESIGN.md"

PROBE_BIN_DIR = "/usr/local/bin"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def active_lines(text: str) -> list[str]:
    """去掉空行与注释（`#`/`;`）后的配置行。"""

    lines: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped[0] in "#;":
            continue
        lines.append(stripped)
    return lines


def readwrite_paths(text: str) -> list[list[str]]:
    """取出所有生效 `ReadWritePaths=` 行的路径 token。"""

    values: list[list[str]] = []
    for line in active_lines(text):
        if not line.startswith("ReadWritePaths="):
            continue
        values.append(line.split("=", 1)[1].split())
    return values


# ---- S1：升级 drop-in vs 主单元 ------------------------------------------------


def test_upgrade_dropin_exists_and_widens_only_the_probe_bin_dir() -> None:
    # 启用升级时必须安装的 drop-in：只追加 probe_bin 同目录，不动别的加固项。
    assert DROPIN.is_file()
    lines = active_lines(read(DROPIN))
    assert lines == ["[Service]", f"ReadWritePaths={PROBE_BIN_DIR}"]
    assert readwrite_paths(read(DROPIN)) == [[PROBE_BIN_DIR]]


def test_main_unit_never_grants_write_access_to_the_probe_bin_dir() -> None:
    # 默认部署不加写权限：主单元的 ReadWritePaths 只有配置与 runtime 目录。
    text = read(UNIT)
    paths = readwrite_paths(text)
    assert paths == [["/xbits/etc", "/run"]]
    assert PROBE_BIN_DIR not in {token for group in paths for token in group}
    # 注释必须指向 drop-in，避免后来者直接把权限加回主单元。
    assert "probe-helper-upgrade.conf" in text


def test_verify_script_checks_the_dropin_only_when_upgrade_is_enabled() -> None:
    script = read(VERIFY)
    assert "check_upgrade_dropin" in script
    assert "10-probe-helper-upgrade.conf" in script
    # 开关关闭时必须走 SKIP（本期 501 不写 probe_bin，不要求 drop-in）。
    assert re.search(r'if \[ "\$UPGRADE_ENABLED" != "true" \]', script)
    # drop-in 文件本身与生效值（systemctl show）都要检查。
    assert 'show_prop "$UNIT" ReadWritePaths' in script
    assert "ReadWritePaths=" in script


def test_acceptance_documents_the_dropin_requirement() -> None:
    text = read(ACCEPTANCE)
    assert "HA-05" in text
    assert "probe-helper-upgrade.conf" in text
    assert "systemd-analyze security" in text
    assert "EROFS" in text


# ---- S2：信任根与文案 ----------------------------------------------------------


def test_acceptance_documents_the_root_owned_allowlist() -> None:
    text = read(ACCEPTANCE)
    assert "HA-29" in text
    assert "allowlist.json" in text
    assert "0600 root:root" in text
    assert re.search(r"BFF\s*不写", text)


def test_design_freezes_the_trust_root_and_the_dropin() -> None:
    text = read(DESIGN)
    assert "allowlist.json" in text
    assert "0600 root:root" in text
    assert "probe-helper-upgrade.conf" in text
    # tmp 必须建在 probe_bin 同目录（同文件系统）——这是 S1 的核心结论。
    assert "同目录" in text
    assert "EROFS" in text
    # 501 文案不得再自称“校验通过”。
    assert "shape/size validated" in text
    assert "artifact validation passed" not in text


def test_verify_script_checks_the_allowlist_permissions() -> None:
    script = read(VERIFY)
    assert "allowlist.json" in script
    assert re.search(r'\[ "\$allow_mode" = "600" \]', script)
