"""环境变量配置：显式、可校验、默认值安全。

所有开关都默认关闭/最保守：

* ``HELPER_ALLOW_RESTART`` 默认 ``0``：重启动作本期实现了但**默认不开放**。
* 白名单路径 ``/xbits/etc`` 与 probe 单元名 ``probe.service`` 是常量，不接受
  环境变量覆盖：它们属于协议契约，不是部署参数。

``--check`` 与真正启动走同一套 ``validate()``，避免“启动时才发现配错”。
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Final

from .peer import PeerLookupError, PeerPolicy, resolve_gid, resolve_uid
from .protocol import MAX_FRAME_BYTES

# 契约常量（不可通过 env 覆盖）。
CONFIG_DIR: Final = "/xbits/etc"
CONFIG_SUFFIX: Final = ".json"
PROBE_UNIT: Final = "probe.service"
SYSTEMCTL_BIN: Final = "/usr/bin/systemctl"

# 默认值。
SOCKET_PATH_DEFAULT: Final = "/run/probe-helper.sock"
SOCKET_MODE_DEFAULT: Final = 0o660
SOCKET_DIR_MODE_DEFAULT: Final = 0o755
SOCKET_PATH_MAX: Final = 100  # sun_path 是 108 字节，留余量
PROBE_BIN_DEFAULT: Final = "/usr/local/bin/probe"
ALLOWED_USER_DEFAULT: Final = "probe-ui"
MAX_FRAME_MIN: Final = 1024
MAX_FRAME_MAX: Final = 1024 * 1024
LOG_LEVELS: Final = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})

_TRUE_VALUES: Final = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES: Final = frozenset({"0", "false", "no", "off", ""})


class ConfigError(ValueError):
    """配置不可用：``--check`` 退出 2，启动时直接拒绝起来。"""


def _parse_bool(raw: str, *, name: str) -> bool:
    text = raw.strip().lower()
    if text in _TRUE_VALUES:
        return True
    if text in _FALSE_VALUES:
        return False
    raise ConfigError(f"{name} must be one of 0/1/true/false, got {raw!r}")


def _parse_int(raw: str, *, name: str, minimum: int, maximum: int) -> int:
    try:
        value = int(raw.strip(), 10)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be within [{minimum}, {maximum}], got {value}")
    return value


def _parse_float(raw: str, *, name: str, minimum: float, maximum: float) -> float:
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be within [{minimum}, {maximum}], got {value}")
    return value


@dataclass(frozen=True)
class Settings:
    socket_path: str = SOCKET_PATH_DEFAULT
    socket_mode: int = SOCKET_MODE_DEFAULT
    socket_dir_mode: int = SOCKET_DIR_MODE_DEFAULT
    allowed_uid_spec: str = ALLOWED_USER_DEFAULT
    allowed_gid_spec: str = ALLOWED_USER_DEFAULT
    allow_root: bool = True
    probe_bin: str = PROBE_BIN_DEFAULT
    config_dir: str = CONFIG_DIR
    allow_restart: bool = False
    max_frame_bytes: int = MAX_FRAME_BYTES
    request_timeout_s: float = 5.0
    subprocess_timeout_s: float = 10.0
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        source = os.environ if env is None else env
        defaults = cls()
        allow_restart = defaults.allow_restart
        if "HELPER_ALLOW_RESTART" in source:
            allow_restart = _parse_bool(source["HELPER_ALLOW_RESTART"], name="HELPER_ALLOW_RESTART")
        max_frame = defaults.max_frame_bytes
        if "HELPER_MAX_FRAME_BYTES" in source:
            max_frame = _parse_int(
                source["HELPER_MAX_FRAME_BYTES"],
                name="HELPER_MAX_FRAME_BYTES",
                minimum=MAX_FRAME_MIN,
                maximum=MAX_FRAME_MAX,
            )
        request_timeout = defaults.request_timeout_s
        if "HELPER_REQUEST_TIMEOUT_S" in source:
            request_timeout = _parse_float(
                source["HELPER_REQUEST_TIMEOUT_S"],
                name="HELPER_REQUEST_TIMEOUT_S",
                minimum=0.5,
                maximum=60.0,
            )
        subprocess_timeout = defaults.subprocess_timeout_s
        if "HELPER_SUBPROCESS_TIMEOUT_S" in source:
            subprocess_timeout = _parse_float(
                source["HELPER_SUBPROCESS_TIMEOUT_S"],
                name="HELPER_SUBPROCESS_TIMEOUT_S",
                minimum=1.0,
                maximum=120.0,
            )
        return cls(
            socket_path=source.get("HELPER_SOCKET_PATH", defaults.socket_path),
            allowed_uid_spec=source.get("HELPER_ALLOWED_UID", defaults.allowed_uid_spec),
            allowed_gid_spec=source.get("HELPER_ALLOWED_GID", defaults.allowed_gid_spec),
            allow_root=_parse_bool(
                source.get("HELPER_ALLOW_ROOT", "1"), name="HELPER_ALLOW_ROOT"
            ),
            probe_bin=source.get("HELPER_PROBE_BIN", defaults.probe_bin),
            allow_restart=allow_restart,
            max_frame_bytes=max_frame,
            request_timeout_s=request_timeout,
            subprocess_timeout_s=subprocess_timeout,
            log_level=source.get("HELPER_LOG_LEVEL", defaults.log_level).strip().upper(),
        )

    def with_overrides(
        self, *, socket_path: str | None = None, log_level: str | None = None
    ) -> Settings:
        if socket_path is None and log_level is None:
            return self
        return replace(
            self,
            socket_path=self.socket_path if socket_path is None else socket_path,
            log_level=self.log_level if log_level is None else log_level.strip().upper(),
        )

    def peer_policy(self) -> PeerPolicy:
        try:
            uid = resolve_uid(self.allowed_uid_spec)
            gid = resolve_gid(self.allowed_gid_spec)
        except PeerLookupError as exc:
            raise ConfigError(str(exc)) from exc
        return PeerPolicy(allowed_uid=uid, allowed_gid=gid, allow_root=self.allow_root)

    def validate(self) -> None:
        """结构性校验 + 依赖可执行性校验。不创建任何文件。"""

        if not os.path.isabs(self.socket_path):
            raise ConfigError(f"HELPER_SOCKET_PATH must be absolute, got {self.socket_path!r}")
        if len(self.socket_path.encode("utf-8")) > SOCKET_PATH_MAX:
            raise ConfigError(
                f"HELPER_SOCKET_PATH must be at most {SOCKET_PATH_MAX} bytes "
                f"(AF_UNIX sun_path limit), got {self.socket_path!r}"
            )
        if self.socket_path.endswith("/"):
            raise ConfigError(f"HELPER_SOCKET_PATH must not end with '/', got {self.socket_path!r}")
        socket_dir = os.path.dirname(self.socket_path) or "/"
        if not os.path.isdir(socket_dir):
            raise ConfigError(f"socket directory does not exist: {socket_dir!r}")
        if not 0 <= self.socket_mode <= 0o777:
            raise ConfigError(f"socket_mode out of range: {self.socket_mode:o}")
        if not os.path.isabs(self.config_dir):
            raise ConfigError(f"config directory must be absolute, got {self.config_dir!r}")
        if self.config_dir != CONFIG_DIR:
            raise ConfigError(
                f"config directory is a protocol constant ({CONFIG_DIR}), "
                f"got {self.config_dir!r}"
            )
        if not os.path.isabs(self.probe_bin):
            raise ConfigError(f"HELPER_PROBE_BIN must be absolute, got {self.probe_bin!r}")
        if not os.path.isfile(self.probe_bin):
            raise ConfigError(f"probe binary not found: {self.probe_bin!r}")
        if not os.access(self.probe_bin, os.X_OK):
            raise ConfigError(f"probe binary is not executable: {self.probe_bin!r}")
        if self.allow_restart and not os.access(SYSTEMCTL_BIN, os.X_OK):
            raise ConfigError(f"HELPER_ALLOW_RESTART=1 but {SYSTEMCTL_BIN} is not executable")
        if self.log_level not in LOG_LEVELS:
            raise ConfigError(
                f"HELPER_LOG_LEVEL must be one of {sorted(LOG_LEVELS)}, got {self.log_level!r}"
            )
        if not MAX_FRAME_MIN <= self.max_frame_bytes <= MAX_FRAME_MAX:
            raise ConfigError(
                f"max_frame_bytes must be within [{MAX_FRAME_MIN}, {MAX_FRAME_MAX}], "
                f"got {self.max_frame_bytes}"
            )
        if not 0.5 <= self.request_timeout_s <= 60.0:
            raise ConfigError(f"request_timeout_s out of range: {self.request_timeout_s}")
        if not 1.0 <= self.subprocess_timeout_s <= 120.0:
            raise ConfigError(f"subprocess_timeout_s out of range: {self.subprocess_timeout_s}")
        # uid/gid 必须能解析：配错名字时宁可在启动/--check 阶段就失败。
        self.peer_policy()


__all__ = [
    "CONFIG_DIR",
    "CONFIG_SUFFIX",
    "PROBE_BIN_DEFAULT",
    "PROBE_UNIT",
    "SOCKET_PATH_DEFAULT",
    "SYSTEMCTL_BIN",
    "ConfigError",
    "Settings",
]
