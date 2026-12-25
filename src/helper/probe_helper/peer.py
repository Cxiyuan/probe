"""SO_PEERCRED 鉴权。

内核在 ``connect()`` 时就把对端 euid/egid/pid 记在 socket 上，服务端
``getsockopt(SO_PEERCRED)`` 读到的是**不可伪造**的身份；不依赖客户端自报的
任何字段（env、header、argv 都可以随便伪造）。

读凭据的函数做成可注入的（``Server(peer_reader=...)``），测试不需要 root、
也不需要真的 ``setuid`` 就能覆盖允许/拒绝两条路径。
"""

from __future__ import annotations

import grp
import pwd
import socket
import struct
from dataclasses import dataclass

# Linux 上 SO_PEERCRED 的取值；用 getattr 兜底是为了让 macOS 上的静态检查
# （本地 IDE / mypy）也能 import，生产环境只在 Linux 运行。
SO_PEERCRED: int = getattr(socket, "SO_PEERCRED", 17)

# struct ucred { pid_t pid; uid_t uid; gid_t gid; } —— 三个 32 位有符号整数。
UCRED_STRUCT = struct.Struct("3i")


class PeerLookupError(RuntimeError):
    """读不到对端凭据：宁可关连接，也不放行。"""


@dataclass(frozen=True)
class PeerCredentials:
    pid: int
    uid: int
    gid: int


@dataclass(frozen=True)
class PeerPolicy:
    """允许对端：``uid == allowed_uid`` 或 ``gid == allowed_gid``。"""

    allowed_uid: int
    allowed_gid: int
    allow_root: bool = True

    def allows(self, credentials: PeerCredentials) -> bool:
        if self.allow_root and credentials.uid == 0:
            # 运维/排障直接用 root 连 socket；root 本来就能绕过一切文件权限。
            return True
        return credentials.uid == self.allowed_uid or credentials.gid == self.allowed_gid


def read_peer_credentials(sock: socket.socket) -> PeerCredentials:
    """从已 accept 的连接上读内核记录的对端凭据。"""

    raw = sock.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, UCRED_STRUCT.size)
    if len(raw) != UCRED_STRUCT.size:
        raise PeerLookupError(f"SO_PEERCRED returned {len(raw)} bytes, expected {UCRED_STRUCT.size}")
    pid, uid, gid = UCRED_STRUCT.unpack(raw)
    return PeerCredentials(pid=pid, uid=uid, gid=gid)


def resolve_uid(spec: str) -> int:
    """``"probe-ui"`` / ``"1000"`` → uid。名字查不到就报错，不要静默降级。"""

    text = spec.strip()
    if not text:
        raise PeerLookupError("allowed uid must not be empty")
    if text.isdigit():
        return int(text)
    try:
        return pwd.getpwnam(text).pw_uid
    except KeyError as exc:
        raise PeerLookupError(f"unknown user {text!r}") from exc


def resolve_gid(spec: str) -> int:
    """``"probe-ui"`` / ``"1000"`` → gid。"""

    text = spec.strip()
    if not text:
        raise PeerLookupError("allowed gid must not be empty")
    if text.isdigit():
        return int(text)
    try:
        return grp.getgrnam(text).gr_gid
    except KeyError as exc:
        raise PeerLookupError(f"unknown group {text!r}") from exc


__all__ = [
    "SO_PEERCRED",
    "UCRED_STRUCT",
    "PeerCredentials",
    "PeerLookupError",
    "PeerPolicy",
    "read_peer_credentials",
    "resolve_gid",
    "resolve_uid",
]
