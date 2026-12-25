"""入口：``python -m manger`` 启动；``--check`` 只校验配置，不建库不联网。"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from manger import CONTRACT, PHASE, SERVICE_NAME, __version__
from manger.settings import ConfigError, Settings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="manger",
        description=f"{SERVICE_NAME} management backend (local, single probe)",
    )
    parser.add_argument("--host", default=None, help="bind address (loopback only)")
    parser.add_argument("--port", type=int, default=None, help="bind port")
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate configuration and exit; does not create the database",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = Settings.from_env().with_overrides(host=args.host, port=args.port)
        settings.validate()
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.check:
        print(
            json.dumps(
                {
                    "status": "ok",
                    "service": SERVICE_NAME,
                    "version": __version__,
                    "phase": PHASE,
                    "contract": CONTRACT,
                    "host": settings.host,
                    "port": settings.port,
                    # 只回显配置值；这里不检查目录是否存在（--check 不碰磁盘/不建目录）。
                    "ui_dir": settings.ui_dir,
                    "probe_url": settings.probe_url,
                    "probe_unit": settings.probe_unit,
                    "db_path": settings.db_path,
                    "helper": {
                        "socket": settings.helper_socket,
                        "timeout_s": settings.helper_timeout_s,
                    },
                    "security": {
                        "cookie_name": settings.cookie_name,
                        "cookie_secure": settings.cookie_secure,
                        "session_ttl_s": settings.session_ttl_s,
                        "min_password_len": settings.min_password_len,
                        "trust_proxy": settings.trust_proxy,
                    },
                    "sampler": {
                        "enabled": settings.enable_sampler,
                        "interval_s": settings.sample_interval_s,
                        "retention_s": settings.sample_retention_s,
                        "persist_retention_s": settings.sample_persist_retention_s,
                    },
                    "probe": {
                        "max_concurrency": settings.probe_max_concurrency,
                        "max_body": settings.max_upstream_body,
                        "auth": "bearer" if settings.probe_token else "none",
                    },
                    "logs": {
                        "limit_max": settings.log_limit_max,
                        # SSE 并发名额（journalctl --follow 子进程上限）。
                        "stream_max": settings.log_stream_max,
                    },
                },
                ensure_ascii=False,
                sort_keys=True,
            )
        )
        return 0

    import uvicorn

    from manger.app import create_app

    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        log_level="info",
        access_log=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
