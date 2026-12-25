"""升级骨架（T-41）：artifact 的路径/校验和/大小校验，只读、不替换。

``upgrade.probe`` 的**协议**在这一期冻结：入参、错误码、目录与上限都可测；真正的
“校验 sha256 → 备份旧二进制 → 原子替换 → 可选重启”留到有发布产物与签名策略的
下一期（设计见 DESIGN §14）。本模块只做校验：

* 不写盘、不创建目录、不执行 artifact、不产生任何子进程；
* 不下载：artifact 必须由 **root / 运维**预先落盘到 ``UPDATES_DIR``（`0700 root:root`）；
  BFF 不写这个目录，也不接受 URL；
* 不读 artifact 内容：``sha256`` 参数只校验格式。实现期的判据是**运维提供的
  root-owned allowlist**（``updates/allowlist.json``，`0600 root:root`）：artifact 的
  内容哈希必须命中 allowlist 才允许替换，RPC 入参的 ``sha256`` 只是“请求方声明”；
  签名 / 受控上传列为未来项（DESIGN §14.5）。本期 501 不下载也不读 allowlist；
* 路径纪律与 ``validate_config_path`` 同构：先 ``realpath`` 再判前缀，``..`` 直接
  拒绝，末段符号链接也拒绝（升级会执行这个文件，内容寻址的 artifact 不该是别名）；
  **硬链接（``st_nlink != 1``）同样拒绝**：第二个名字可能在 ``updates/`` 之外，
  helper 校验完的字节与稍后要复制的字节会变成两回事（allowlist 也会被绕过）。

校验顺序刻意分成“纯内存”和“碰文件系统”两段，供 ``actions._upgrade_probe`` 在
开关关闭时不 stat 调用方给的路径：``validate_artifact_shape`` →
``HELPER_ALLOW_UPGRADE`` → ``resolve_artifact_path`` → ``validate_artifact_size``。
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import PurePosixPath
from typing import Final

from .errors import InvalidParamsError, PathNotAllowedError
from .settings import MAX_ARTIFACT_BYTES, MAX_ARTIFACT_PATH_CHARS, UPDATES_DIR

_SHA256_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")
_CONTROL_CHARS: Final = ("\x00", "\n", "\r", "\t")
# 运维维护的“允许升级到哪些 artifact”清单：实现在 ``UPDATES_DIR`` 内，
# ``0600 root:root``，由 root/运维写入，BFF 不可写。本期 501 不读它；
# 导出常量 + ``allowlist_path()`` 是为了让部署、verify-helper.sh 与测试用同一个名字。
ALLOWLIST_NAME: Final = "allowlist.json"


def allowlist_path(base: str = UPDATES_DIR) -> str:
    """返回 ``<updates>/allowlist.json``：实现期“内容 sha256 是否被允许”的唯一判据。

    本期只钉名字/位置：``upgrade.probe`` 固定 501，不下载、不读 allowlist、不比对
    artifact 内容哈希。部署侧（DESIGN §14.5）要求该文件 ``0600 root:root``。
    """

    return os.path.join(base, ALLOWLIST_NAME)


def validate_sha256(raw: object) -> str:
    """``sha256`` 必须是 64 位小写 hex：大写/短/长/非字符串都是 400 ``invalid_params``。

    本期只校验**格式**：内容是 64 MiB 的 artifact，比对哈希属于实现阶段（DESIGN §14），
    骨架不在 501 之前做一次没有后续动作的整文件读。实现期的比对判据是 root-owned
    ``updates/allowlist.json``（``allowlist_path()``），而不是这个 RPC 入参。
    """

    if not isinstance(raw, str):
        raise InvalidParamsError("sha256 must be a string")
    if not _SHA256_PATTERN.match(raw):
        raise InvalidParamsError("sha256 must be 64 lowercase hex characters")
    return raw


def validate_artifact_shape(raw: object) -> str:
    """``artifact_path`` 的纯内存校验（不触碰文件系统）。"""

    if not isinstance(raw, str):
        raise InvalidParamsError("artifact_path must be a string")
    if not raw:
        raise InvalidParamsError("artifact_path must not be empty")
    if len(raw) > MAX_ARTIFACT_PATH_CHARS:
        raise InvalidParamsError(
            f"artifact_path must be at most {MAX_ARTIFACT_PATH_CHARS} characters"
        )
    if any(char in raw for char in _CONTROL_CHARS):
        raise PathNotAllowedError("artifact_path must not contain control characters")
    if not raw.startswith("/"):
        raise PathNotAllowedError("artifact_path must be absolute")
    if ".." in PurePosixPath(raw).parts:
        raise PathNotAllowedError("artifact_path must not contain '..' segments")
    return raw


def resolve_artifact_path(raw: str, *, base: str = UPDATES_DIR) -> str:
    """把已通过形态校验的 ``artifact_path`` 收敛成 ``base`` 内的单链接普通文件。"""

    base_real = os.path.realpath(base)
    real = os.path.realpath(raw)
    if real == base_real:
        raise PathNotAllowedError(
            "artifact_path must point at a file, not the updates directory itself"
        )
    if not real.startswith(base_real + os.sep):
        raise PathNotAllowedError(f"artifact_path must resolve inside {base}")
    if os.path.islink(raw):
        # 末段符号链接一律拒绝：内容寻址的 artifact 只用普通文件。
        raise PathNotAllowedError(f"artifact_path must not be a symlink: {raw}")
    try:
        info = os.stat(real)
    except FileNotFoundError as exc:
        raise PathNotAllowedError(f"artifact does not exist: {real}") from exc
    except OSError as exc:
        raise PathNotAllowedError(f"artifact is not readable: {real}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise PathNotAllowedError(f"artifact must be a regular file: {real}")
    if info.st_nlink != 1:
        # 硬链接：同一 inode 有第二个名字，第二个名字可以在 updates/ 之外（BFF 可写
        # 的目录里），校验与复制之间内容可被改写。只接受单链接的普通文件。
        # 实现期仍需用 ``O_NOFOLLOW``/``openat2(RESOLVE_NO_SYMLINKS)`` 在**打开时**
        # 把这条纪律闭环（stat 与 open 之间还有 TOCTOU 窗口，DESIGN §14.4）。
        raise PathNotAllowedError(
            f"artifact must not be a hard link (st_nlink={info.st_nlink}): {real}"
        )
    return real


def validate_artifact_size(real: str, *, max_bytes: int = MAX_ARTIFACT_BYTES) -> int:
    """artifact 必须是 1 B..``max_bytes``；返回字节数（超限是参数错误，不是路径错误）。"""

    try:
        size = os.stat(real).st_size
    except OSError as exc:
        raise PathNotAllowedError(f"artifact is not readable: {real}") from exc
    if size <= 0:
        raise InvalidParamsError(f"artifact must not be empty: {real}")
    if size > max_bytes:
        raise InvalidParamsError(
            f"artifact must be at most {max_bytes} bytes, got {size}"
        )
    return size


__all__ = [
    "ALLOWLIST_NAME",
    "allowlist_path",
    "resolve_artifact_path",
    "validate_artifact_shape",
    "validate_artifact_size",
    "validate_sha256",
]
