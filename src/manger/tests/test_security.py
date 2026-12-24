"""口令哈希、令牌与登录限速。"""

from __future__ import annotations

import pytest

from manger.security import (
    AttemptThrottle,
    hash_password,
    new_token,
    token_fingerprint,
    tokens_equal,
    verify_password,
)


def test_hash_roundtrip() -> None:
    encoded = hash_password("s3cret-passphrase")
    assert encoded.startswith("scrypt$")
    assert verify_password("s3cret-passphrase", encoded)
    assert not verify_password("s3cret-passphrasE", encoded)


def test_hash_is_salted() -> None:
    assert hash_password("same-password") != hash_password("same-password")


def test_verify_rejects_garbage() -> None:
    assert not verify_password("x", "")
    assert not verify_password("x", "scrypt$1$2$3")
    assert not verify_password("x", "argon2$1$2$3$4$5")
    assert not verify_password("x", "scrypt$1$1$1$notbase64$also")


def test_tokens() -> None:
    token = new_token(16)
    assert len(token) >= 16
    assert token_fingerprint(token) == token_fingerprint(token)
    assert token_fingerprint(token) != token_fingerprint(new_token(16))
    assert tokens_equal(token, token)
    assert not tokens_equal(token, token + "x")


def test_throttle_blocks_and_recovers() -> None:
    now = [0.0]
    throttle = AttemptThrottle(max_failures=2, window_s=10.0, clock=lambda: now[0])

    assert throttle.state("k").blocked_for_s == 0.0
    assert throttle.record_failure("k").blocked_for_s == 0.0
    blocked = throttle.record_failure("k")
    assert blocked.blocked_for_s > 0.0
    assert throttle.state("k").failures == 2

    now[0] = 4.0
    assert throttle.state("k").blocked_for_s > 0.0

    now[0] = 11.0
    assert throttle.state("k").blocked_for_s == 0.0


def test_throttle_reset() -> None:
    throttle = AttemptThrottle(max_failures=1, window_s=60.0)
    throttle.record_failure("k")
    assert throttle.state("k").blocked_for_s > 0.0
    throttle.reset("k")
    assert throttle.state("k").blocked_for_s == 0.0
    assert throttle.size() == 0


def test_throttle_rejects_bad_arguments() -> None:
    with pytest.raises(ValueError):
        AttemptThrottle(max_failures=0)
    with pytest.raises(ValueError):
        AttemptThrottle(window_s=0.0)
