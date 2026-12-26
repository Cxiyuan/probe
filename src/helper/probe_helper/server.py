"""单线程 socket 服务：accept → 校验对端 → 读一帧 → 回一帧 → 关闭。

刻意不用线程池/多进程：helper 只服务本机的 BFF 和运维，串行处理让“同时只
有一个特权动作在跑”成为结构事实，也避免为并发引入锁和竞态。

读帧用**整帧总预算**（``settings.request_timeout_s``），不是每次 ``recv`` 的
单次超时：慢速分片（每 < timeout 发 1 字节）无法把连接拖成永久半开，超时后回
408 并关闭连接（QA S4）。
"""

from __future__ import annotations

import errno
import logging
import os
import selectors
import signal
import socket
import stat
import threading
from collections.abc import Callable
from types import FrameType

from .actions import Actions
from .peer import PeerCredentials, PeerLookupError, PeerPolicy, read_peer_credentials
from .protocol import (
    INTERNAL_ERROR,
    PEER_NOT_ALLOWED,
    REQUEST_TIMEOUT,
    ProtocolError,
    Request,
    Response,
    encode_response,
    error_response,
    ok_response,
    parse_request,
    read_frame,
)
from .settings import Settings

LOG = logging.getLogger("probe_helper")

PeerReader = Callable[[socket.socket], PeerCredentials]

# accept 循环的轮询间隔：让 SIGTERM 能在 0.5s 内生效。
_POLL_INTERVAL_S = 0.5
_LISTEN_BACKLOG = 16
# 残留 socket 探活超时：连不上就认为上一个进程已死。
_STALE_PROBE_TIMEOUT_S = 0.2


class Server:
    def __init__(
        self,
        settings: Settings,
        actions: Actions,
        policy: PeerPolicy,
        *,
        peer_reader: PeerReader = read_peer_credentials,
    ) -> None:
        self._settings = settings
        self._actions = actions
        self._policy = policy
        self._peer_reader = peer_reader
        self._running = False

    def serve_forever(self) -> None:
        listener = self._bind()
        selector = selectors.DefaultSelector()
        selector.register(listener, selectors.EVENT_READ)
        self._running = True
        self._install_signal_handlers()
        try:
            while self._running:
                for _key, _mask in selector.select(timeout=_POLL_INTERVAL_S):
                    try:
                        conn, _address = listener.accept()
                    except OSError as exc:
                        if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                            continue
                        raise
                    with conn:
                        self._serve_connection(conn)
        finally:
            self._running = False
            selector.close()
            listener.close()
            self._unlink_socket()

    def shutdown(self) -> None:
        """让 ``serve_forever`` 在下一轮循环退出（测试/信号共用）。"""

        self._running = False

    # ---- socket 生命周期 -------------------------------------------------

    def _bind(self) -> socket.socket:
        path = self._settings.socket_path
        self._remove_stale(path)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # 先以 0600 出现，再 chmod/chown 到目标权限，避免权限收紧前的窗口。
        previous_umask = os.umask(0o177)
        try:
            listener.bind(path)
        except OSError:
            listener.close()
            raise
        finally:
            os.umask(previous_umask)
        try:
            os.chmod(path, self._settings.socket_mode)
            self._chown_if_allowed(path)
        except OSError:
            listener.close()
            self._unlink_socket()
            raise
        listener.listen(_LISTEN_BACKLOG)
        LOG.info(
            "listening on %s mode=%04o owner=%d:%d",
            path,
            self._settings.socket_mode,
            self._policy.allowed_uid,
            self._policy.allowed_gid,
        )
        return listener

    def _chown_if_allowed(self, path: str) -> None:
        target = (self._policy.allowed_uid, self._policy.allowed_gid)
        if os.geteuid() != 0 and target != (os.geteuid(), os.getegid()):
            # 非 root 跑不起真正的部署形态；测试里只允许 chown 到自己。
            LOG.warning(
                "not running as root: socket stays owned by %d:%d instead of %d:%d",
                os.geteuid(),
                os.getegid(),
                *target,
            )
            return
        os.chown(path, *target)

    def _remove_stale(self, path: str) -> None:
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(info.st_mode):
            raise RuntimeError(f"refusing to replace non-socket path: {path}")
        if self._is_live(path):
            raise RuntimeError(f"another probe-helper is already listening on {path}")
        os.unlink(path)
        LOG.warning("removed stale socket %s", path)

    @staticmethod
    def _is_live(path: str) -> bool:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(_STALE_PROBE_TIMEOUT_S)
        try:
            probe.connect(path)
        except OSError:
            return False
        finally:
            probe.close()
        return True

    def _unlink_socket(self) -> None:
        path = self._settings.socket_path
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return
        except OSError as exc:  # pragma: no cover - 目录权限异常时只记录
            LOG.warning("cannot stat socket %s: %s", path, exc)
            return
        if stat.S_ISSOCK(info.st_mode):
            try:
                os.unlink(path)
            except OSError as exc:
                LOG.warning("cannot remove socket %s: %s", path, exc)

    def _install_signal_handlers(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return
        for signum in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(signum, self._on_signal)
            except (ValueError, OSError):  # pragma: no cover - 非主线程/受限环境
                continue

    def _on_signal(self, signum: int, _frame: FrameType | None) -> None:
        LOG.info("received signal %d, shutting down", signum)
        self._running = False

    # ---- 单连接处理 -------------------------------------------------------

    def _serve_connection(self, conn: socket.socket) -> None:
        try:
            credentials = self._peer_reader(conn)
        except (PeerLookupError, OSError) as exc:
            LOG.warning("cannot read peer credentials: %s", exc)
            return
        if not self._policy.allows(credentials):
            LOG.warning(
                "rejected peer pid=%d uid=%d gid=%d", credentials.pid, credentials.uid, credentials.gid
            )
            self._send(
                conn,
                error_response(None, PEER_NOT_ALLOWED, "peer credentials are not allowed"),
            )
            return

        request: Request | None = None
        try:
            # 整帧总预算（不是每次 recv 的单次超时）：read_frame 在每次读之前把
            # 剩余预算交给 socket，慢速分片无法把连接拖成“永久半开”（QA S4）。
            frame = read_frame(
                conn.recv,
                max_bytes=self._settings.max_frame_bytes,
                timeout_s=self._settings.request_timeout_s,
                prepare=conn.settimeout,
            )
            request = parse_request(frame, max_bytes=self._settings.max_frame_bytes)
            result = self._actions.invoke(request.action, request.params)
            response = ok_response(request.id, result)
            LOG.info(
                "action=%s id=%s peer_uid=%d status=ok",
                request.action,
                request.id,
                credentials.uid,
            )
        except ProtocolError as exc:
            LOG.warning(
                "action=%s id=%s peer_uid=%d status=%d code=%s",
                request.action if request else "-",
                request.id if request else "-",
                credentials.uid,
                exc.status,
                exc.code,
            )
            response = error_response(request.id if request else None, exc.code, exc.message)
        except TimeoutError:
            # 预算耗尽（或单次 recv 超时）：回 408 后由 with 块关闭连接，不留半开。
            LOG.warning("peer_uid=%d status=408 code=%s", credentials.uid, REQUEST_TIMEOUT)
            response = error_response(None, REQUEST_TIMEOUT, "timed out while reading the frame")
        except OSError as exc:
            LOG.warning("peer_uid=%d socket error: %s", credentials.uid, exc)
            return
        except Exception:  # 任何未预期异常都必须封成信封，不能半开连接丢掉
            LOG.exception("unhandled error while serving request")
            response = error_response(
                request.id if request else None, INTERNAL_ERROR, "internal error"
            )
        self._send(conn, response)

    def _send(self, conn: socket.socket, response: Response) -> None:
        payload = encode_response(response, max_bytes=self._settings.max_frame_bytes)
        try:
            conn.settimeout(self._settings.request_timeout_s)
            conn.sendall(payload)
        except OSError as exc:
            LOG.warning("failed to send response: %s", exc)


__all__ = ["PeerReader", "Server"]
