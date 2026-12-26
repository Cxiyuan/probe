"""服务端端到端：真实临时 UNIX socket + 注入式 SO_PEERCRED。"""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from probe_helper.actions import Actions
from probe_helper.peer import PeerCredentials, PeerPolicy
from probe_helper.server import Server
from probe_helper.settings import Settings
from tests.conftest import FakeRunner

READY_TIMEOUT_S = 5.0
CLIENT_TIMEOUT_S = 5.0

# SO_PEERCRED 是 Linux 专有；helper 只部署在 Linux。macOS 上这些用例没有意义，
# 但注入式用例（peer 拒绝、socket 冲突/残留处理）在任何平台都跑。
needs_so_peercred = pytest.mark.skipif(
    not hasattr(socket, "SO_PEERCRED"),
    reason="SO_PEERCRED (Linux) is required for the real credential path",
)


def make_settings(socket_dir: Path, *, max_frame: int = 64 * 1024, timeout: float = 1.0) -> Settings:
    return Settings(
        socket_path=str(socket_dir / "helper.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
        max_frame_bytes=max_frame,
        request_timeout_s=timeout,
    )


def read_line(conn: socket.socket) -> bytes:
    buffer = bytearray()
    while not buffer.endswith(b"\n"):
        chunk = conn.recv(4096)
        if not chunk:
            break
        buffer.extend(chunk)
    return bytes(buffer).strip()


def connect(path: str) -> socket.socket:
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(CLIENT_TIMEOUT_S)
    conn.connect(path)
    return conn


def call(path: str, payload: dict[str, Any] | bytes) -> dict[str, Any]:
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8") + b"\n"
    with connect(path) as conn:
        conn.sendall(raw)
        response = read_line(conn)
    assert response, "server closed without a response"
    decoded: dict[str, Any] = json.loads(response)
    return decoded


def call_without_sending(path: str) -> dict[str, Any]:
    with connect(path) as conn:
        response = read_line(conn)
    assert response, "server closed without a response"
    decoded: dict[str, Any] = json.loads(response)
    return decoded


def wait_until_ready(path: str) -> None:
    deadline = time.monotonic() + READY_TIMEOUT_S
    while time.monotonic() < deadline:
        if os.path.exists(path):
            try:
                with connect(path):
                    return
            except OSError:
                pass
        time.sleep(0.02)
    raise AssertionError(f"server did not become ready on {path}")


@contextmanager
def running_server(
    socket_dir: Path,
    *,
    config_dir: Path | None = None,
    runner: FakeRunner | None = None,
    policy: PeerPolicy | None = None,
    actions: Actions | None = None,
    max_frame: int = 64 * 1024,
    timeout: float = 1.0,
) -> Iterator[tuple[Server, str, FakeRunner]]:
    settings = make_settings(socket_dir, max_frame=max_frame, timeout=timeout)
    fake_runner = FakeRunner() if runner is None else runner
    effective_actions = actions or Actions(
        probe_bin="/opt/probe/bin/probe",
        config_dir=str(config_dir or socket_dir),
        runner=fake_runner,
    )
    effective_policy = policy or PeerPolicy(allowed_uid=os.getuid(), allowed_gid=os.getgid())
    server = Server(settings, effective_actions, effective_policy)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        wait_until_ready(settings.socket_path)
        yield server, settings.socket_path, fake_runner
    finally:
        server.shutdown()
        thread.join(timeout=READY_TIMEOUT_S)
        assert not thread.is_alive(), "server thread did not stop"


def make_config_actions(root: Path, config_dir: Path, runner: FakeRunner) -> Actions:
    """带临时写路径的 Actions：socket 端到端用例不去碰 /xbits。"""

    return Actions(
        probe_bin="/opt/probe/bin/probe",
        config_dir=str(config_dir),
        config_target=str(config_dir / "probe.json"),
        revisions_dir=str(config_dir / ".revisions"),
        drafts_dir=str(root / "run" / "drafts"),
        lock_path=str(root / "run" / "apply.lock"),
        runner=runner,
    )


@needs_so_peercred
def test_ping_roundtrip(short_dir: Path) -> None:
    with running_server(short_dir) as (_server, path, _runner):
        response = call(path, {"id": "r1", "action": "ping", "params": {}})
    assert response["id"] == "r1"
    assert response["ok"] is True
    assert response["error"] is None
    assert response["result"]["pong"] is True


@needs_so_peercred
def test_sequential_requests_on_separate_connections(short_dir: Path) -> None:
    with running_server(short_dir) as (_server, path, _runner):
        first = call(path, {"id": "a", "action": "ping"})
        second = call(path, {"id": "b", "action": "ping"})
    assert first["ok"] is True
    assert second["ok"] is True
    assert first["id"] == "a"
    assert second["id"] == "b"


@needs_so_peercred
def test_config_validate_over_socket(short_dir: Path, config_dir: Path) -> None:
    with running_server(short_dir, config_dir=config_dir) as (_server, path, runner):
        response = call(
            path,
            {"id": "v1", "action": "config.validate", "params": {"path": str(config_dir / "probe.json")}},
        )
    assert response["ok"] is True
    assert runner.last_argv == [
        "/opt/probe/bin/probe",
        "--check-config",
        os.path.realpath(config_dir / "probe.json"),
    ]


@needs_so_peercred
def test_unknown_action_response(short_dir: Path) -> None:
    with running_server(short_dir) as (_server, path, _runner):
        response = call(path, {"id": "x", "action": "config.delete"})
    assert response["ok"] is False
    assert response["result"] is None
    assert response["error"]["code"] == "unknown_action"
    assert response["id"] == "x"


@needs_so_peercred
def test_bad_json_response(short_dir: Path) -> None:
    with running_server(short_dir) as (_server, path, _runner):
        response = call(path, b"{not json}\n")
    assert response["ok"] is False
    assert response["error"]["code"] == "bad_json"
    assert response["id"] is None


@needs_so_peercred
def test_oversized_frame_response(short_dir: Path) -> None:
    with running_server(short_dir, max_frame=1024) as (_server, path, _runner):
        response = call(path, b"x" * 4096)
    assert response["ok"] is False
    assert response["error"]["code"] == "frame_too_large"


def test_peer_rejected_before_reading_request(short_dir: Path) -> None:
    settings = make_settings(short_dir)
    policy = PeerPolicy(allowed_uid=os.getuid(), allowed_gid=os.getgid())
    server = Server(
        settings,
        Actions(probe_bin="/opt/probe/bin/probe", runner=FakeRunner()),
        policy,
        peer_reader=lambda _sock: PeerCredentials(pid=9, uid=4242, gid=4242),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        wait_until_ready(settings.socket_path)
        response = call_without_sending(settings.socket_path)
    finally:
        server.shutdown()
        thread.join(timeout=READY_TIMEOUT_S)
    assert response["ok"] is False
    assert response["id"] is None
    assert response["error"]["code"] == "peer_not_allowed"


@needs_so_peercred
def test_socket_permissions(short_dir: Path) -> None:
    with running_server(short_dir) as (_server, path, _runner):
        info = os.stat(path)
        mode = stat.S_IMODE(info.st_mode)
    assert mode == 0o660
    assert info.st_uid == os.getuid()


@needs_so_peercred
def test_read_timeout_returns_408(short_dir: Path) -> None:
    with running_server(short_dir, timeout=0.2) as (_server, path, _runner):
        response = call_without_sending(path)
    assert response["ok"] is False
    assert response["error"]["code"] == "request_timeout"


@needs_so_peercred
def test_slow_fragmented_frame_is_cut_off_by_the_total_budget(short_dir: Path) -> None:
    """慢速分片：每 < timeout 发 1 字节，也必须在总预算内 408 并断开（QA S4）。"""

    with running_server(short_dir, timeout=0.5) as (_server, path, _runner):
        conn = connect(path)
        try:
            started = time.monotonic()
            # 每 0.2s 一个字节：每次都小于 0.5s 的单次 recv 超时，但整帧永远读不完。
            while time.monotonic() - started < 3.0:
                try:
                    conn.sendall(b"{")
                except OSError:
                    # 预算耗尽后 helper 已关闭连接，后续写入收到 EPIPE/ECONNRESET。
                    break
                time.sleep(0.2)
            response = read_line(conn)
            elapsed = time.monotonic() - started
        finally:
            conn.close()

    payload = json.loads(response)
    assert payload["ok"] is False
    assert payload["result"] is None
    assert payload["error"]["code"] == "request_timeout"
    # 总预算 0.5s：不允许一直拖到客户端放弃（否则就是无限半开连接）。
    assert elapsed < 3.0


@needs_so_peercred
def test_unexpected_error_is_wrapped(short_dir: Path, config_dir: Path) -> None:
    runner = FakeRunner(raises=ValueError("boom"))
    with running_server(short_dir, config_dir=config_dir, runner=runner) as (_server, path, _runner):
        response = call(
            path,
            {"id": "e1", "action": "config.validate", "params": {"path": str(config_dir / "probe.json")}},
        )
    assert response["ok"] is False
    assert response["id"] == "e1"
    assert response["error"]["code"] == "internal_error"


def test_shutdown_removes_socket(short_dir: Path) -> None:
    settings = make_settings(short_dir)
    server = Server(
        settings,
        Actions(probe_bin="/opt/probe/bin/probe", runner=FakeRunner()),
        PeerPolicy(allowed_uid=os.getuid(), allowed_gid=os.getgid()),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    wait_until_ready(settings.socket_path)
    server.shutdown()
    thread.join(timeout=READY_TIMEOUT_S)
    assert not thread.is_alive()
    assert not os.path.exists(settings.socket_path)


@needs_so_peercred
def test_stale_socket_is_replaced(short_dir: Path) -> None:
    path = short_dir / "helper.sock"
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(path))
    stale.close()
    assert path.exists()
    with running_server(short_dir) as (_server, socket_path, _runner):
        response = call(socket_path, {"id": "s1", "action": "ping"})
    assert response["ok"] is True


def test_refuses_non_socket_path(short_dir: Path) -> None:
    path = short_dir / "helper.sock"
    path.write_text("not a socket", encoding="utf-8")
    server = Server(
        make_settings(short_dir),
        Actions(probe_bin="/opt/probe/bin/probe", runner=FakeRunner()),
        PeerPolicy(allowed_uid=os.getuid(), allowed_gid=os.getgid()),
    )
    with pytest.raises(RuntimeError):
        server.serve_forever()


def test_refuses_when_another_instance_is_live(short_dir: Path) -> None:
    path = short_dir / "helper.sock"
    live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    live.bind(str(path))
    live.listen(1)
    server = Server(
        make_settings(short_dir),
        Actions(probe_bin="/opt/probe/bin/probe", runner=FakeRunner()),
        PeerPolicy(allowed_uid=os.getuid(), allowed_gid=os.getgid()),
    )
    try:
        with pytest.raises(RuntimeError):
            server.serve_forever()
    finally:
        live.close()



@needs_so_peercred
def test_config_validate_content_over_socket(
    short_dir: Path, config_dir: Path, runner: FakeRunner
) -> None:
    actions = make_config_actions(short_dir, config_dir, runner)
    with running_server(short_dir, actions=actions) as (_server, path, _runner):
        response = call(
            path,
            {
                "id": "vc1",
                "action": "config.validate_content",
                "params": {"content": '{"capture":{"interface":"eth0"}}\n'},
            },
        )
    assert response["ok"] is True
    assert response["id"] == "vc1"
    assert response["result"] == {"valid": True, "exit_code": 0, "stderr_tail": ""}
    assert runner.last_argv[1] == "--check-config"


@needs_so_peercred
def test_config_apply_and_conflict_over_socket(
    short_dir: Path, config_dir: Path, runner: FakeRunner
) -> None:
    actions = make_config_actions(short_dir, config_dir, runner)
    content = '{"capture":{"interface":"eth0"}}\n'
    with running_server(short_dir, actions=actions) as (_server, path, _runner):
        applied = call(
            path, {"id": "ap1", "action": "config.apply", "params": {"content": content}}
        )
        conflict = call(
            path,
            {
                "id": "ap2",
                "action": "config.apply",
                "params": {"content": content, "expected_revision": "f" * 64},
            },
        )
        revisions = call(path, {"id": "rv1", "action": "config.revisions", "params": {}})

    assert applied["ok"] is True, applied
    assert applied["result"]["path"] == str(config_dir / "probe.json")
    assert applied["result"]["restarted"] is False
    assert conflict["ok"] is False
    assert conflict["result"] is None
    assert conflict["error"]["code"] == "revision_conflict"
    assert revisions["ok"] is True
    assert revisions["result"]["active"] == applied["result"]["revision"]
    assert [item["revision"] for item in revisions["result"]["revisions"]] == [
        applied["result"]["previous_revision"]
    ]


@needs_so_peercred
def test_config_revisions_over_socket_without_a_target(short_dir: Path) -> None:
    runner = FakeRunner()
    actions = make_config_actions(short_dir, short_dir / "config", runner)
    with running_server(short_dir, actions=actions) as (_server, path, _runner):
        response = call(path, {"id": "rv0", "action": "config.revisions"})
    assert response["ok"] is True
    assert response["result"] == {"revisions": [], "active": ""}


@needs_so_peercred
def test_version_and_upgrade_over_socket(short_dir: Path) -> None:
    """version 可读；upgrade.probe 默认 501（参数校验先于开关，但不泄露文件系统）。"""

    runner = FakeRunner(stdout=b"probe 0.1.0 (contract v1)\n")
    socket_path = str(short_dir / "helper.sock")
    actions = Actions(
        probe_bin="/opt/probe/bin/probe",
        socket_path=socket_path,
        config_dir=str(short_dir),
        runner=runner,
    )
    with running_server(short_dir, actions=actions) as (_server, path, _runner):
        version = call(path, {"id": "v1", "action": "version"})
        disabled = call(
            path,
            {
                "id": "u1",
                "action": "upgrade.probe",
                "params": {
                    "artifact_path": "/var/lib/probe-helper/updates/probe.bin",
                    "sha256": "a" * 64,
                },
            },
        )
        bad_sha = call(
            path,
            {
                "id": "u2",
                "action": "upgrade.probe",
                "params": {
                    "artifact_path": "/var/lib/probe-helper/updates/probe.bin",
                    "sha256": "a" * 63,
                },
            },
        )

    assert version["ok"] is True, version
    assert version["result"]["probe_version"] == "probe 0.1.0 (contract v1)"
    assert version["result"]["socket"] == socket_path
    assert version["result"]["upgrade_enabled"] is False
    assert disabled["ok"] is False
    assert disabled["result"] is None
    assert disabled["error"]["code"] == "unsupported"
    assert bad_sha["ok"] is False
    assert bad_sha["error"]["code"] == "invalid_params"
