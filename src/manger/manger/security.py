"""口令哈希、随机令牌与登录失败限速。

只使用标准库：scrypt 用于口令（避免引入 argon2 二进制依赖），
sha256 用于会话令牌落库（库里不存明文令牌）。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

SCRYPT_N = 1 << 14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024
SCRYPT_PREFIX = "scrypt"


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def new_token(num_bytes: int = 32) -> str:
    """URL 安全随机令牌。"""

    return secrets.token_urlsafe(num_bytes)


def token_fingerprint(token: str) -> str:
    """会话令牌落库前的指纹。"""

    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
        maxmem=SCRYPT_MAXMEM,
    )
    return "$".join(
        (
            SCRYPT_PREFIX,
            str(SCRYPT_N),
            str(SCRYPT_R),
            str(SCRYPT_P),
            _b64e(salt),
            _b64e(digest),
        )
    )


def verify_password(password: str, encoded: str) -> bool:
    """恒定时比较；任何格式异常一律视为不匹配。"""

    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != SCRYPT_PREFIX:
        return False
    try:
        n = int(parts[1], 10)
        r = int(parts[2], 10)
        p = int(parts[3], 10)
        salt = _b64d(parts[4])
        expected = _b64d(parts[5])
    except (ValueError, TypeError):
        return False
    if n <= 1 or r < 1 or p < 1 or not salt or not expected:
        return False
    try:
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
            maxmem=SCRYPT_MAXMEM,
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(actual, expected)


def tokens_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


@dataclass(frozen=True, slots=True)
class ThrottleState:
    blocked_for_s: float
    failures: int


class AttemptThrottle:
    """滑动窗口失败计数。命中上限后在窗口内一律拒绝。"""

    def __init__(
        self,
        max_failures: int = 5,
        window_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_failures < 1:
            raise ValueError("max_failures must be >= 1")
        if window_s <= 0:
            raise ValueError("window_s must be > 0")
        self._max_failures = max_failures
        self._window_s = window_s
        self._clock = clock
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _pruned(self, key: str, now: float) -> deque[float] | None:
        """只读路径：不创建桶，桶空即回收，避免状态泄漏。"""

        bucket = self._failures.get(key)
        if bucket is None:
            return None
        while bucket and now - bucket[0] > self._window_s:
            bucket.popleft()
        if not bucket:
            self._failures.pop(key, None)
            return None
        return bucket

    def _state_of(self, bucket: deque[float], now: float) -> ThrottleState:
        if len(bucket) < self._max_failures:
            return ThrottleState(blocked_for_s=0.0, failures=len(bucket))
        return ThrottleState(
            blocked_for_s=max(0.0, self._window_s - (now - bucket[0])),
            failures=len(bucket),
        )

    def state(self, key: str) -> ThrottleState:
        now = self._clock()
        with self._lock:
            bucket = self._pruned(key, now)
            if bucket is None:
                return ThrottleState(blocked_for_s=0.0, failures=0)
            return self._state_of(bucket, now)

    def record_failure(self, key: str) -> ThrottleState:
        now = self._clock()
        with self._lock:
            bucket = self._failures.get(key)
            if bucket is None:
                bucket = deque()
                self._failures[key] = bucket
            while bucket and now - bucket[0] > self._window_s:
                bucket.popleft()
            bucket.append(now)
            return self._state_of(bucket, now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def size(self) -> int:
        """仅用于测试断言与内存自检。"""

        with self._lock:
            return len(self._failures)
