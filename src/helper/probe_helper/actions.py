"""固定动作白名单：helper 的全部特权面都在这个文件里。

纪律（改这个文件前先读 DESIGN.md）：

* 只有 ``SPECS`` 里登记的动作可以被调用；未知动作直接 404，不做前缀匹配。
* 每个动作的参数集合是固定的；多传一个字段就 400，不“宽容地忽略”。
* 只允许 ``subprocess.run([argv...])`` 形式：list argv、capture_output、超时硬失败，
  永远不交给 shell 解释（CI 的 privilege guard 会扫这行，换个说法前先读 DESIGN §6）。
* 子进程环境是白名单（``PATH`` + ``PROBE_API_TOKEN``），不继承 helper 的整套 env。
* 路径先 ``realpath`` 再判定是否落在 ``/xbits/etc`` 内，``..``/符号链接越界/非
  ``.json`` 一律拒绝。
"""

from __future__ import annotations

import os
import stat
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Final, Protocol

from . import SERVICE_NAME, __version__
from .protocol import (
    INVALID_PARAMS,
    PATH_NOT_ALLOWED,
    UNKNOWN_ACTION,
    UPSTREAM_FAILED,
    UPSTREAM_TIMEOUT,
    ProtocolError,
)
from .settings import CONFIG_DIR, CONFIG_SUFFIX, PROBE_UNIT, SYSTEMCTL_BIN

# 子进程输出的回传上限：只回尾部，避免把整份配置/日志塞进 64 KiB 帧。
STDERR_TAIL_CHARS: Final = 4096
# 单进程环境白名单；helper 是 root，不能把整套环境透给子进程。
_SUBPROCESS_PATH: Final = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_ENV_ALLOWLIST: Final = ("PROBE_API_TOKEN",)
_SYSTEMCTL_ENV_ALLOWLIST: Final = ("SYSTEMD_LOG_LEVEL", "LANG")
MAX_PATH_CHARS: Final = 4096


class UnknownActionError(ProtocolError):
    def __init__(self, message: str) -> None:
        super().__init__(UNKNOWN_ACTION, message, status=404)


class InvalidParamsError(ProtocolError):
    def __init__(self, message: str) -> None:
        super().__init__(INVALID_PARAMS, message, status=400)


class PathNotAllowedError(ProtocolError):
    def __init__(self, message: str) -> None:
        super().__init__(PATH_NOT_ALLOWED, message, status=400)


class UnsupportedError(ProtocolError):
    """动作在设计里存在，但本期不实现（501）。"""

    def __init__(self, message: str) -> None:
        super().__init__("unsupported", message, status=501)


class UpstreamFailedError(ProtocolError):
    def __init__(self, message: str) -> None:
        super().__init__(UPSTREAM_FAILED, message, status=502)


class UpstreamTimeoutError(ProtocolError):
    def __init__(self, message: str) -> None:
        super().__init__(UPSTREAM_TIMEOUT, message, status=504)


class Runner(Protocol):
    """``subprocess.run`` 的最小子集；测试注入 fake 断言 argv。"""

    def __call__(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        ...


def subprocess_env() -> dict[str, str]:
    """交给 probe 的最小环境。"""

    env = {"PATH": _SUBPROCESS_PATH}
    for name in _ENV_ALLOWLIST:
        value = os.environ.get(name)
        if value:
            env[name] = value
    return env


def systemctl_env() -> dict[str, str]:
    env = {"PATH": _SUBPROCESS_PATH}
    for name in _SYSTEMCTL_ENV_ALLOWLIST:
        value = os.environ.get(name)
        if value:
            env[name] = value
    return env


def run_command(
    argv: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """唯一的子进程出口：list argv、捕获输出、超时硬失败、不经过 shell。"""

    checked = [str(item) for item in argv]
    if any("\x00" in item for item in checked):
        raise ValueError("argv must not contain NUL bytes")
    return subprocess.run(
        checked,
        capture_output=True,
        timeout=timeout,
        check=False,
        env=dict(env) if env is not None else subprocess_env(),
    )


def tail_text(raw: bytes, *, limit: int = STDERR_TAIL_CHARS) -> str:
    text = raw.decode("utf-8", errors="replace")
    return text[-limit:] if len(text) > limit else text


def validate_config_path(
    raw: object,
    *,
    base: str = CONFIG_DIR,
    require_exists: bool = True,
) -> str:
    """把请求里的 ``path`` 收敛成 ``/xbits/etc`` 内的真实路径，否则抛错。"""

    if not isinstance(raw, str):
        raise InvalidParamsError("path must be a string")
    if not raw:
        raise InvalidParamsError("path must not be empty")
    if len(raw) > MAX_PATH_CHARS:
        raise InvalidParamsError(f"path must be at most {MAX_PATH_CHARS} characters")
    if any(char in raw for char in ("\x00", "\n", "\r", "\t")):
        raise PathNotAllowedError("path must not contain control characters")
    if not raw.startswith("/"):
        raise PathNotAllowedError("path must be absolute")
    parts = PurePosixPath(raw).parts
    if ".." in parts:
        raise PathNotAllowedError("path must not contain '..' segments")
    if not raw.endswith(CONFIG_SUFFIX):
        raise PathNotAllowedError(f"path must end with {CONFIG_SUFFIX}")

    base_real = os.path.realpath(base)
    real = os.path.realpath(raw)
    if real != base_real and not real.startswith(base_real + os.sep):
        raise PathNotAllowedError(f"path must resolve inside {base}")
    if real == base_real:
        raise PathNotAllowedError("path must point at a file, not the config directory itself")
    if not real.endswith(CONFIG_SUFFIX):
        raise PathNotAllowedError(f"path must resolve to a {CONFIG_SUFFIX} file")
    if require_exists:
        try:
            info = os.stat(real)
        except FileNotFoundError as exc:
            raise PathNotAllowedError(f"config file does not exist: {real}") from exc
        except OSError as exc:
            raise PathNotAllowedError(f"config file is not readable: {real}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise PathNotAllowedError(f"path must be a regular file: {real}")
    return real


@dataclass(frozen=True)
class ActionSpec:
    """白名单登记项；``implemented=False`` 的动作本期返回 501。"""

    name: str
    params: frozenset[str]
    implemented: bool
    description: str


SPECS: Final[tuple[ActionSpec, ...]] = (
    ActionSpec(
        name="config.validate",
        params=frozenset({"path"}),
        implemented=True,
        description="probe --check-config <path>（路径必须在 /xbits/etc 内）",
    ),
    ActionSpec(
        name="config.apply",
        params=frozenset({"path"}),
        implemented=False,
        description="原子替换 + 备份 + revision（T-37 接入，本期 501）",
    ),
    ActionSpec(
        name="system.restart_probe",
        params=frozenset(),
        implemented=True,
        description="systemctl restart probe.service（受 HELPER_ALLOW_RESTART 控制）",
    ),
    ActionSpec(
        name="ping",
        params=frozenset(),
        implemented=True,
        description="连通性与版本探测",
    ),
)

REGISTRY: Final[dict[str, ActionSpec]] = {spec.name: spec for spec in SPECS}


class Actions:
    """白名单执行器；构造后不可变，避免运行期被追加动作。"""

    def __init__(
        self,
        *,
        probe_bin: str,
        allow_restart: bool = False,
        config_dir: str = CONFIG_DIR,
        subprocess_timeout_s: float = 10.0,
        runner: Runner | None = None,
        systemctl_bin: str = SYSTEMCTL_BIN,
    ) -> None:
        self._probe_bin = probe_bin
        self._allow_restart = allow_restart
        self._config_dir = config_dir
        self._timeout_s = subprocess_timeout_s
        self._runner: Runner = run_command if runner is None else runner
        self._systemctl_bin = systemctl_bin

    @property
    def actions(self) -> tuple[str, ...]:
        return tuple(spec.name for spec in SPECS)

    def invoke(self, action: str, params: Mapping[str, Any]) -> dict[str, Any]:
        spec = REGISTRY.get(action)
        if spec is None:
            raise UnknownActionError(f"unknown action {action!r}")
        self._check_params(spec, params)
        if action == "ping":
            return self._ping()
        if action == "config.validate":
            return self._config_validate(params["path"])
        if action == "config.apply":
            raise UnsupportedError(
                "config.apply is not implemented yet; tracked as T-37 "
                "(atomic replace + backup + revision)"
            )
        return self._restart_probe()

    def _check_params(self, spec: ActionSpec, params: Mapping[str, Any]) -> None:
        if not isinstance(params, Mapping):
            raise InvalidParamsError("params must be a mapping")
        extra = sorted(str(key) for key in params if key not in spec.params)
        missing = sorted(spec.params - set(params))
        if extra:
            raise InvalidParamsError(
                f"action {spec.name!r} takes no extra params, got: {', '.join(extra)}"
            )
        if missing:
            raise InvalidParamsError(
                f"action {spec.name!r} requires: {', '.join(missing)}"
            )

    def _ping(self) -> dict[str, Any]:
        return {"pong": True, "service": SERVICE_NAME, "version": __version__}

    def _config_validate(self, raw_path: object) -> dict[str, Any]:
        real = validate_config_path(raw_path, base=self._config_dir)
        argv = [self._probe_bin, "--check-config", real]
        completed = self._run(argv, env=subprocess_env())
        exit_code = completed.returncode
        stderr_tail = tail_text(completed.stderr or b"")
        if exit_code not in (0, 2):
            raise UpstreamFailedError(
                f"probe --check-config exited with {exit_code}: {stderr_tail[-512:]}"
            )
        return {
            "path": real,
            "exit_code": exit_code,
            "valid": exit_code == 0,
            "stderr_tail": stderr_tail,
        }

    def _restart_probe(self) -> dict[str, Any]:
        if not self._allow_restart:
            raise UnsupportedError(
                "system.restart_probe is disabled; set HELPER_ALLOW_RESTART=1 to enable"
            )
        argv = [self._systemctl_bin, "restart", PROBE_UNIT]
        completed = self._run(argv, env=systemctl_env())
        exit_code = completed.returncode
        stderr_tail = tail_text(completed.stderr or b"")
        if exit_code != 0:
            raise UpstreamFailedError(
                f"systemctl restart {PROBE_UNIT} exited with {exit_code}: {stderr_tail[-512:]}"
            )
        return {"unit": PROBE_UNIT, "exit_code": exit_code, "stderr_tail": stderr_tail}

    def _run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            return self._runner(argv, timeout=self._timeout_s, env=env)
        except subprocess.TimeoutExpired as exc:
            raise UpstreamTimeoutError(
                f"{os.path.basename(argv[0])} timed out after {self._timeout_s:g}s"
            ) from exc
        except FileNotFoundError as exc:
            raise UpstreamFailedError(f"executable not found: {argv[0]}") from exc
        except OSError as exc:
            raise UpstreamFailedError(
                f"failed to run {os.path.basename(argv[0])}: {exc.strerror or exc}"
            ) from exc


__all__ = [
    "REGISTRY",
    "SPECS",
    "ActionSpec",
    "Actions",
    "InvalidParamsError",
    "PathNotAllowedError",
    "Runner",
    "UnknownActionError",
    "UnsupportedError",
    "UpstreamFailedError",
    "UpstreamTimeoutError",
    "run_command",
    "subprocess_env",
    "tail_text",
    "validate_config_path",
]
