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
from .configstore import KEEP_REVISIONS, effective_max_content_bytes
from .errors import UpstreamFailedError
from .peer import PeerPolicy
from .server import Server
from .settings import (
    APPLY_LOCK_PATH,
    CONFIG_DIR,
    CONFIG_TARGET,
    DRAFTS_DIR,
    MAX_ARTIFACT_BYTES,
    PROBE_UNIT,
    RELEASES_DIR,
    REVISIONS_DIR,
    SYSTEMCTL_BIN,
    UPDATES_DIR,
    ConfigError,
    Settings,
)

LOG = logging.getLogger("probe_helper")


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

    try:
        config_gid: int | None = settings.config_gid()
    except ConfigError:
        config_gid = None
    return {
        "status": "ok",
        "service": SERVICE_NAME,
        "version": __version__,
        "protocol": PROTOCOL,
        "phase": "T-41",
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
        "config": {
            "group": settings.config_group,
            "group_gid": config_gid,
            "target": CONFIG_TARGET,
            "revisions_dir": REVISIONS_DIR,
            "drafts_dir": DRAFTS_DIR,
            "lock": APPLY_LOCK_PATH,
            "keep_revisions": KEEP_REVISIONS,
            "max_content_bytes": effective_max_content_bytes(settings.max_frame_bytes),
        },
        # 版本清单（T-41）：--check 本身**不调用** probe（DESIGN §8），否则部署自检
        # 会依赖 probe 可执行；probe 版本只在 version 动作里查。
        # 段名是 ``versions`` 而不是 ``version``：顶层 ``version`` 已经是 service 版本
        # 字符串（既有 --check 契约），同一个字典里不能有重复键，也不把它从 string
        # 改成 object 去打破已有消费者。
        "versions": {
            "helper_version": __version__,
            "probe_bin": settings.probe_bin,
            "probe_version": None,
        },
        # 升级骨架（T-41）：协议已冻结，替换实现待发布产物（DESIGN §14）。
        "upgrade": {
            "enabled": settings.allow_upgrade,
            "updates_dir": UPDATES_DIR,
            "releases_dir": RELEASES_DIR,
            "max_artifact_bytes": MAX_ARTIFACT_BYTES,
            "target_bin": settings.probe_bin,
            "implemented": False,
        },
        "limits": {
            "max_frame_bytes": settings.max_frame_bytes,
            "request_timeout_s": settings.request_timeout_s,
            "subprocess_timeout_s": settings.subprocess_timeout_s,
        },
        "actions": [spec.name for spec in SPECS],
        "unsupported_actions": [spec.name for spec in SPECS if not spec.implemented],
        "apply_enabled": settings.allow_config_apply,
        "restart_enabled": settings.allow_restart,
        "upgrade_enabled": settings.allow_upgrade,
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
        allow_config_apply=settings.allow_config_apply,
        allow_upgrade=settings.allow_upgrade,
        socket_path=settings.socket_path,
        config_dir=settings.config_dir,
        config_gid=settings.config_gid(),
        subprocess_timeout_s=settings.subprocess_timeout_s,
        max_frame_bytes=settings.max_frame_bytes,
    )
    try:
        actions.ensure_runtime_dirs()
    except UpstreamFailedError as exc:
        # root 起不来就是部署有问题（/run 不可写）；非 root 只可能是开发/CI，降级成警告。
        if os.geteuid() == 0:
            print(f"error: {exc.message}", file=sys.stderr)
            return 1
        LOG.warning("runtime directories are not writable here: %s", exc.message)
    server = Server(settings, actions, policy)
    try:
        server.serve_forever()
    except (RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - 由 systemd/CLI 触发
    raise SystemExit(main())
