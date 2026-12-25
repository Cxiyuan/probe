"""动作层错误：``actions`` 与 ``configstore`` 共用，避免两者互相 import。

错误码是稳定契约（``protocol.py::STATUS_FOR_CODE``、DESIGN §2）；BFF 只按
``error.code`` 分支，``message`` 只用于展示。
"""

from __future__ import annotations

from .protocol import (
    APPLY_BUSY,
    CONFIG_INVALID,
    INVALID_CONTENT,
    INVALID_PARAMS,
    PATH_NOT_ALLOWED,
    REVISION_CONFLICT,
    UNKNOWN_ACTION,
    UPSTREAM_FAILED,
    UPSTREAM_TIMEOUT,
    ProtocolError,
)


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
    """动作在设计里存在，但本期不实现 / 开关关闭（501）。"""

    def __init__(self, message: str) -> None:
        super().__init__("unsupported", message, status=501)


class UpstreamFailedError(ProtocolError):
    def __init__(self, message: str) -> None:
        super().__init__(UPSTREAM_FAILED, message, status=502)


class UpstreamTimeoutError(ProtocolError):
    def __init__(self, message: str) -> None:
        super().__init__(UPSTREAM_TIMEOUT, message, status=504)


class InvalidContentError(ProtocolError):
    """``content`` 形态不合法（非字符串、空、超限、非 UTF-8 文本）：400。"""

    def __init__(self, message: str) -> None:
        super().__init__(INVALID_CONTENT, message, status=400)


class RevisionConflictError(ProtocolError):
    """``expected_revision`` 与当前内容不符：409，BFF 需要重新取配置。"""

    def __init__(self, message: str) -> None:
        super().__init__(REVISION_CONFLICT, message, status=409)


class ConfigInvalidError(ProtocolError):
    """probe ``--check-config`` 拒绝新内容：422，目标文件保持不变。

    错误封套只有 ``{code,message}``，因此 ``stderr_tail`` 既作为属性保留给
    测试/日志，也拼进 ``message``：BFF 要展示定位信息只能从这里取。
    """

    def __init__(self, message: str, *, stderr_tail: str = "", exit_code: int = 2) -> None:
        super().__init__(CONFIG_INVALID, message, status=422)
        self.stderr_tail = stderr_tail
        self.exit_code = exit_code


class ApplyBusyError(ProtocolError):
    """apply 锁在超时内拿不到：409（同内容重试即可，不是客户端错误）。"""

    def __init__(self, message: str) -> None:
        super().__init__(APPLY_BUSY, message, status=409)


__all__ = [
    "ApplyBusyError",
    "ConfigInvalidError",
    "InvalidContentError",
    "InvalidParamsError",
    "PathNotAllowedError",
    "RevisionConflictError",
    "UnknownActionError",
    "UnsupportedError",
    "UpstreamFailedError",
    "UpstreamTimeoutError",
]
