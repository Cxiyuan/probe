"""SO_PEERCRED：允许/拒绝判定与凭据解析。"""

from __future__ import annotations

import os
import socket
from typing import cast

import pytest

from probe_helper import peer
from probe_helper.peer import (
    UCRED_STRUCT,
    PeerCredentials,
    PeerLookupError,
    PeerPolicy,
    read_peer_credentials,
    resolve_gid,
    resolve_uid,
)


class FakeSocket:
    """只实现 getsockopt 的 socket 替身，用于注入内核返回值。"""

    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.calls: list[tuple[int, int, int]] = []

    def getsockopt(self, level: int, option: int, size: int) -> bytes:
        self.calls.append((level, option, size))
        return self.payload


def as_socket(fake: FakeSocket) -> socket.socket:
    return cast(socket.socket, fake)


def test_ucr_ed_layout_is_three_ints() -> None:
    assert UCRED_STRUCT.size == 12
    pid, uid, gid = UCRED_STRUCT.unpack(UCRED_STRUCT.pack(4242, 1000, 1000))
    assert (pid, uid, gid) == (4242, 1000, 1000)


def test_read_peer_credentials_uses_so_peercred() -> None:
    fake = FakeSocket(UCRED_STRUCT.pack(77, 1000, 1001))
    credentials = read_peer_credentials(as_socket(fake))
    assert credentials == PeerCredentials(pid=77, uid=1000, gid=1001)
    level, option, size = fake.calls[0]
    assert level == socket.SOL_SOCKET
    assert option == peer.SO_PEERCRED
    assert size == UCRED_STRUCT.size


def test_read_peer_credentials_rejects_short_payload() -> None:
    fake = FakeSocket(b"\x00\x00")
    with pytest.raises(PeerLookupError):
        read_peer_credentials(as_socket(fake))


def test_policy_allows_uid_match() -> None:
    policy = PeerPolicy(allowed_uid=1000, allowed_gid=1000)
    assert policy.allows(PeerCredentials(pid=1, uid=1000, gid=50))


def test_policy_allows_gid_match() -> None:
    policy = PeerPolicy(allowed_uid=1000, allowed_gid=1000)
    assert policy.allows(PeerCredentials(pid=1, uid=2000, gid=1000))


def test_policy_rejects_unknown_peer() -> None:
    policy = PeerPolicy(allowed_uid=1000, allowed_gid=1000)
    assert not policy.allows(PeerCredentials(pid=1, uid=2000, gid=2000))


def test_policy_allows_root_by_default() -> None:
    policy = PeerPolicy(allowed_uid=1000, allowed_gid=1000)
    assert policy.allows(PeerCredentials(pid=1, uid=0, gid=0))


def test_policy_can_disable_root() -> None:
    policy = PeerPolicy(allowed_uid=1000, allowed_gid=1000, allow_root=False)
    assert not policy.allows(PeerCredentials(pid=1, uid=0, gid=0))


def test_resolve_uid_accepts_numeric_and_current_user() -> None:
    assert resolve_uid("0") == 0
    assert resolve_uid(str(os.getuid())) == os.getuid()


def test_resolve_uid_rejects_unknown_user() -> None:
    with pytest.raises(PeerLookupError):
        resolve_uid("probe-helper-no-such-user")
    with pytest.raises(PeerLookupError):
        resolve_uid("   ")


def test_resolve_gid_accepts_numeric_and_rejects_unknown_group() -> None:
    assert resolve_gid(str(os.getgid())) == os.getgid()
    with pytest.raises(PeerLookupError):
        resolve_gid("probe-helper-no-such-group")


def test_so_peercred_constant_matches_platform_value() -> None:
    assert getattr(socket, "SO_PEERCRED", 17) == peer.SO_PEERCRED
    assert isinstance(peer.SO_PEERCRED, int)
