"""唯一的子进程出口：list argv、capture_output、超时硬失败、不经过 shell。

``actions``（validate/restart）与 ``configstore``（--check-config）都从这里出去，
特权进程里不出现第二个 ``subprocess`` 调用点：CI 的 privilege guard 只认这个文件
（见 DESIGN §6）。
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Mapping, Sequence
from typing import Final, Protocol

from .errors import UpstreamFailedError, UpstreamTimeoutError

# 子进程输出的回传上限：只回尾部，避免把整份配置/日志塞进 64 KiB 帧。
STDERR_TAIL_CHARS: Final = 4096
# stderr 里只要出现这些词，整行都不回传：probe 经常把配置值原样打出来。
_SECRET_LINE_PATTERN: Final = re.compile(
    r"token|secret|password|api[_-]?key", re.IGNORECASE
)
_REDACTED_LINE: Final = "[redacted: line matched token/secret/password/api_key]"
# 单进程环境白名单；helper 是 root，不能把整套环境透给子进程。
_SUBPROCESS_PATH: Final = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_ENV_ALLOWLIST: Final = ("PROBE_API_TOKEN",)
_SYSTEMCTL_ENV_ALLOWLIST: Final = ("SYSTEMD_LOG_LEVEL", "LANG")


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


def execute(
    runner: Runner,
    argv: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """跑一次子进程，并把超时/缺失可执行文件映射成协议错误。"""

    try:
        return runner(argv, timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        raise UpstreamTimeoutError(
            f"{os.path.basename(argv[0])} timed out after {timeout:g}s"
        ) from exc
    except FileNotFoundError as exc:
        raise UpstreamFailedError(f"executable not found: {argv[0]}") from exc
    except OSError as exc:
        raise UpstreamFailedError(
            f"failed to run {os.path.basename(argv[0])}: {exc.strerror or exc}"
        ) from exc


def tail_text(raw: bytes, *, limit: int = STDERR_TAIL_CHARS) -> str:
    text = raw.decode("utf-8", errors="replace")
    return text[-limit:] if len(text) > limit else text


def redact_secrets(text: str) -> str:
    """按行掩码疑似密钥，保留行数与换行，方便 BFF 定位第几行出错。"""

    if not text:
        return text
    redacted: list[str] = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        redacted.append(
            (_REDACTED_LINE if _SECRET_LINE_PATTERN.search(body) else body) + ending
        )
    return "".join(redacted)


__all__ = [
    "STDERR_TAIL_CHARS",
    "Runner",
    "execute",
    "redact_secrets",
    "run_command",
    "subprocess_env",
    "systemctl_env",
    "tail_text",
]
