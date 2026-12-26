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
# 凭证类关键词覆盖 HTTP 头/会话/身份：`Authorization: Bearer ...`、`Cookie: ...`、
# `credential`、`session`（QA P3：token/secret/password 不够，probe 也会回显整个请求头）。
_SECRET_LINE_PATTERN: Final = re.compile(
    r"token|secret|password|passwd|api[_-]?key|authorization|bearer|cookie"
    r"|credential|session",
    re.IGNORECASE,
)
_REDACTED_LINE: Final = (
    "[redacted: line matched token/secret/password/api_key/authorization/bearer"
    "/cookie/credential/session]"
)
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


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _truncate_tail(text: str, *, limit: int) -> str:
    return text[-limit:] if len(text) > limit else text


def tail_text(raw: bytes, *, limit: int = STDERR_TAIL_CHARS) -> str:
    """只取尾部 ``limit`` 个字符。

    **会**从行中间切断：截断后的第一行可能只剩半行，行首的 ``token``/``secret``
    关键词也一起没了。因此回传给 BFF 的输出必须走 :func:`redact_tail`（先脱敏后截断），
    这个函数只留给“已经脱敏/明确安全”的场景与测试使用。
    """

    return _truncate_tail(_decode(raw), limit=limit)


def redact_secrets(text: str) -> str:
    """按行掩码疑似密钥，保留行数与换行，方便 BFF 定位第几行出错。

    掩码判据是**整行**匹配：行内出现关键词就整行替换。因此脱敏必须发生在任何
    截断之前——先截断会把行从中间切开，关键词可能被切掉，掩码就漏了。
    """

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


def redact_tail(raw: bytes, *, limit: int = STDERR_TAIL_CHARS) -> str:
    """**先**按行脱敏完整输出，**再**截断尾部（S3：顺序不能反）。

    ``redact_secrets(tail_text(raw))`` 是错的：``tail_text`` 从行中间切断时，
    被切掉行首的那一行不再命中掩码关键词（例如 ``PROBE_API_TOKEN=...`` 只剩
    ``=...`` 之后的部分），整行如实地把密钥回给了 BFF。这里先对**完整**输出
    做整行掩码，此时任何带关键词的行都已经是 ``[redacted: ...]``，尾部截断最多
    切到这个标记或已经安全的行，不会暴露密钥。
    """

    return _truncate_tail(redact_secrets(_decode(raw)), limit=limit)


def redact_first_line(raw: bytes, *, limit: int) -> str:
    """先对完整输出按行脱敏，再取第一个非空行并截断到 ``limit``。

    与 :func:`redact_tail` 同一条纪律：先脱敏后截断。反过来的话，行尾的关键词
    会被截掉，而它前面的密钥片段留在结果里（``version`` 的版本串也可能带 token）。
    """

    for line in redact_secrets(_decode(raw)).splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:limit]
    return ""


__all__ = [
    "STDERR_TAIL_CHARS",
    "Runner",
    "execute",
    "redact_first_line",
    "redact_secrets",
    "redact_tail",
    "run_command",
    "subprocess_env",
    "systemctl_env",
    "tail_text",
]
