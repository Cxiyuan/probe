"""ULID event_id implementation parameter (SPK-03 section 9 item 1)."""

from __future__ import annotations

import pytest

from probe_ocsf.ids import (
    MAX_TIMESTAMP_MS,
    encode_ulid,
    generate_event_id,
    is_ulid,
    ulid_timestamp_ms,
)


def test_ulid_roundtrip():
    for timestamp in (0, 1_798_202_096_789, MAX_TIMESTAMP_MS):
        value = encode_ulid(timestamp, randomness=b"\x00" * 10)
        assert is_ulid(value)
        assert len(value) == 26
        assert ulid_timestamp_ms(value) == timestamp


def test_ulid_shape_and_rejections():
    assert is_ulid("01J00000000000000000000000")
    assert not is_ulid("01j00000000000000000000000")
    assert not is_ulid("01J0000000000000000000000")
    with pytest.raises(ValueError):
        encode_ulid(-1)
    with pytest.raises(ValueError):
        encode_ulid(MAX_TIMESTAMP_MS + 1)
    with pytest.raises(TypeError):
        encode_ulid(True)
    with pytest.raises(ValueError):
        encode_ulid(1, randomness=b"\x00" * 9)


def test_generate_event_id_uses_observation_time_and_is_unique():
    observed = 1_798_202_096_789
    identifiers = {generate_event_id(observed) for _ in range(500)}
    assert len(identifiers) == 500
    for identifier in identifiers:
        assert ulid_timestamp_ms(identifier) == observed
