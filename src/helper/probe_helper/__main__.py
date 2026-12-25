"""入口：``probe-helper`` 启动 socket 服务；``--check`` 只校验配置不建 socket。"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Sequence
from typing import Any

from . import PROTOCOL, SERVICE_NAME, __version__
from .actions import SPECS, Actions
from .peer import PeerPolicy
from .server import Server
from .settings import (
    CONFIG_DIR,
    PROBE_UNIT,
    SYSTEMCTL_BIN,
    ConfigError,
    Settings,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="probe-helper",
        description="probe privileged helper (fixed action whitelist over AF_UNIX)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate configuration and exit; does not create the socket",
    )
    parser.add_argument("--socket-path", default=None, help="override HELPER_SOCKET_PATH")
    parser.add_argument("--log-level", default=None, help="override HELPER_LOG_LEVEL")
    return parser


def describe(settings: Settings, policy: PeerPolicy) -> dict[str, Any]:
    """``--check`` 的机器可读输出：只有配置摘要，没有 token、没有配置正文。"""

    return {
        "status": "ok",
        "service": SERVICE_NAME,
        "version": __version__,
        "protocol": PROTOCOL,
        "phase": "T-34",
        "socket": {
            "path": settings.socket_path,
            "mode": f"{settings.socket_mode:04o}",
            "dir": os.path.dirname(settings.socket_path) or "/",
            "dir_mode": f"{settings.socket_dir_mode:04o}",
        },
        "peer": {
            "allowed_uid": policy.allowed_uid,
            "allowed_gid": policy.allowed_gid,
            "allow_root": policy.allow_root,
        },
        "probe": {
            "bin": settings.probe_bin,
            "config_dir": CONFIG_DIR,
            "unit": PROBE_UNIT,
            "systemctl": SYSTEMCTL_BIN,
        },
        "limits": {
            "max_frame_bytes": settings.max_frame_bytes,
            "request_timeout_s": settings.request_timeout_s,
            "subprocess_timeout_s": settings.subprocess_timeout_s,
        },
        "actions": [spec.name for spec in SPECS],
        "unsupported_actions": [spec.name for spec in SPECS if not spec.implemented],
        "restart_enabled": settings.allow_restart,
    }


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = Settings.from_env().with_overrides(
            socket_path=args.socket_path,
            log_level=args.log_level,
        )
        settings.validate()
        policy = settings.peer_policy()
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.check:
        print(json.dumps(describe(settings, policy), ensure_ascii=False))
        return 0

    logging.basicConfig(
        stream=sys.stderr,
        level=getattr(logging, settings.log_level),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    actions = Actions(
        probe_bin=settings.probe_bin,
        allow_restart=settings.allow_restart,
        config_dir=settings.config_dir,
        subprocess_timeout_s=settings.subprocess_timeout_s,
    )
    server = Server(settings, actions, policy)
    try:
        server.serve_forever()
    except (RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - 由 systemd/CLI 触发
    raise SystemExit(main())
