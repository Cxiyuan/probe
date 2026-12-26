"""HelperClient：帧编码、错误分类、超时、协议异常（真 Unix socket 假服务）。"""

from __future__ import annotations

import asyncio
import json

import pytest

from manger.helper_client import (
    ACTIONS,
    HelperClient,
    HelperError,
    HelperProtocolError,
    HelperRequestTooLarge,
    HelperTimeout,
    HelperUnavailable,
    encode_request,
    parse_response,
)
from tests.fake_helper import FakeHelper


def test_encode_request_is_a_single_line_frame() -> None:
    frame = encode_request("id-1", "ping", {})
    assert frame.endswith(b"\n")
    assert frame.count(b"\n") == 1
    assert json.loads(frame) == {"id": "id-1", "action": "ping", "params": {}}


def test_parse_response_ok() -> None:
    result = parse_response(b'{"id":"x","ok":true,"result":{"a":1},"error":null}', "x")
    assert result == {"a": 1}
    # helper 响应超限时会把 id 退化成 null，BFF 也得认。
    assert parse_response(b'{"id":null,"ok":true,"result":{},"error":null}', "x") == {}


def test_parse_response_error_carries_code_message_status() -> None:
    with pytest.raises(HelperError) as excinfo:
        parse_response(
            b'{"id":"x","ok":false,"result":null,'
            b'"error":{"code":"config_invalid","message":"bad config"}}',
            "x",
        )
    assert excinfo.value.code == "config_invalid"
    assert excinfo.value.message == "bad config"
    assert excinfo.value.status == 422


@pytest.mark.parametrize(
    "frame",
    [
        b"not json",
        b"[]",
        b'{"id":"other","ok":true,"result":{}}',
        b'{"id":"x","ok":true,"result":null}',
        b'{"id":"x","ok":false,"result":null,"error":null}',
        b'{"id":"x","ok":false,"result":null,"error":{"code":1,"message":"m"}}',
        b'{"id":"x","result":{}}',
    ],
)
def test_parse_response_rejects_malformed_frames(frame: bytes) -> None:
    with pytest.raises(HelperProtocolError):
        parse_response(frame, "x")


def test_call_round_trips_through_unix_socket(fake_helper: FakeHelper) -> None:
    client = HelperClient(fake_helper.path, timeout_s=2.0)
    result = asyncio.run(client.call("config.validate_content", {"content": "{}"}))
    assert result["valid"] is False
    assert result["exit_code"] == 2
    request = fake_helper.calls("config.validate_content")[0]
    assert isinstance(request["id"], str) and request["id"]
    assert request["params"] == {"content": "{}"}


def test_call_reports_helper_error(fake_helper: FakeHelper) -> None:
    fake_helper.errors["config.apply"] = ("apply_busy", "another apply is running")
    client = HelperClient(fake_helper.path, timeout_s=2.0)
    with pytest.raises(HelperError) as excinfo:
        asyncio.run(client.call("config.apply", {"content": "{}", "restart": False}))
    assert excinfo.value.code == "apply_busy"
    assert excinfo.value.status == 409
    assert excinfo.value.message == "another apply is running"


def test_call_maps_missing_socket_to_unavailable(fake_helper: FakeHelper) -> None:
    client = HelperClient(f"{fake_helper.path}.absent", timeout_s=2.0)
    with pytest.raises(HelperUnavailable):
        asyncio.run(client.call("ping"))


def test_call_maps_slow_helper_to_timeout(fake_helper: FakeHelper) -> None:
    fake_helper.delay_s = 0.5
    client = HelperClient(fake_helper.path, timeout_s=0.1)
    with pytest.raises(HelperTimeout):
        asyncio.run(client.call("ping"))


def test_call_maps_malformed_frame_to_protocol_error(fake_helper: FakeHelper) -> None:
    fake_helper.raw_response = b'{"id":null}\n'  # 缺 ok 字段
    client = HelperClient(fake_helper.path, timeout_s=2.0)
    with pytest.raises(HelperProtocolError):
        asyncio.run(client.call("ping"))


def test_call_maps_null_result_to_protocol_error(fake_helper: FakeHelper) -> None:
    fake_helper.raw_response = b'{"id":null,"ok":true,"result":null}\n'
    client = HelperClient(fake_helper.path, timeout_s=2.0)
    with pytest.raises(HelperProtocolError):
        asyncio.run(client.call("ping"))


def test_call_maps_id_mismatch_to_protocol_error(fake_helper: FakeHelper) -> None:
    fake_helper.raw_response = b'{"id":"someone-else","ok":true,"result":{}}\n'
    client = HelperClient(fake_helper.path, timeout_s=2.0)
    with pytest.raises(HelperProtocolError):
        asyncio.run(client.call("ping"))


def test_call_maps_dropped_connection_to_protocol_error(fake_helper: FakeHelper) -> None:
    fake_helper.drop_response = True
    client = HelperClient(fake_helper.path, timeout_s=2.0)
    with pytest.raises(HelperProtocolError):
        asyncio.run(client.call("ping"))


def test_call_rejects_oversized_response_frame(fake_helper: FakeHelper) -> None:
    fake_helper.raw_response = (
        b'{"id":null,"ok":true,"result":{"pad":"' + b"x" * 4096 + b'"}}\n'
    )
    client = HelperClient(fake_helper.path, timeout_s=2.0, max_response_bytes=1024)
    with pytest.raises(HelperProtocolError):
        asyncio.run(client.call("ping"))


def test_call_rejects_oversized_request_frame(fake_helper: FakeHelper) -> None:
    client = HelperClient(fake_helper.path, timeout_s=2.0)
    # 引号在 JSON 字符串里要转义，64 KiB 的正文会编出 > 64 KiB 的帧。
    with pytest.raises(HelperRequestTooLarge):
        asyncio.run(
            client.call("config.validate_content", {"content": '"' * (64 * 1024)})
        )
    assert fake_helper.calls("config.validate_content") == []


def test_call_rejects_unregistered_action(fake_helper: FakeHelper) -> None:
    client = HelperClient(fake_helper.path, timeout_s=2.0)
    with pytest.raises(ValueError):
        asyncio.run(client.call("config.delete", {}))


def test_client_rejects_relative_socket_path() -> None:
    with pytest.raises(ValueError):
        HelperClient("run/probe-helper.sock")


def test_version_action_is_registered_and_round_trips(fake_helper: FakeHelper) -> None:
    """版本动作在冻结白名单里，`version()` 就是无参 ``call("version", {})``。"""

    assert "version" in ACTIONS
    client = HelperClient(fake_helper.path, timeout_s=2.0)
    result = asyncio.run(client.version())
    assert result["helper_version"] == "0.1.0"
    assert result["probe_version"] == "probe 0.2.1 (contract-v1.5.0)"
    assert result["upgrade_enabled"] is False
    assert fake_helper.params_of("version") == [{}]
