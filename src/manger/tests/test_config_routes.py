"""配置写路径：草稿、校验、应用、revisions、回滚、重启（经假 helper socket）。"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger.app import create_app
from manger.helper_client import MAX_REQUEST_FRAME_BYTES
from manger.probe_client import ProbeClient
from manger.routes import config as config_routes
from manger.routes.deps import state_of
from manger.settings import Settings
from tests.conftest import ADMIN_PASSWORD, API, CONFIG_PAYLOAD, CSRF_HEADER, FakeProbe
from tests.fake_helper import FakeHelper, default_result

DRAFT_CONTENT = '{"capture": {"interface": "eth1"}}'
NORMALIZED = json.dumps(json.loads(DRAFT_CONTENT), indent=2, ensure_ascii=False)
REVISION_A = "a" * 64
MAX_DRAFT_BYTES = 48 * 1024


def revision_of(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def build_app(
    settings: Settings,
    fake_probe: FakeProbe,
    *,
    helper_socket: str,
    helper_timeout_s: float = 10.0,
) -> FastAPI:
    probe = ProbeClient(
        settings.probe_url, transport=httpx.MockTransport(fake_probe.handler)
    )
    return create_app(
        replace(
            settings,
            helper_socket=helper_socket,
            helper_timeout_s=helper_timeout_s,
        ),
        probe=probe,
    )


def login(client: TestClient) -> str:
    response = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 200, response.text
    token = response.json()["csrf_token"]
    assert isinstance(token, str)
    return token


@pytest.fixture()
def config_app(
    settings: Settings, fake_probe: FakeProbe, fake_helper: FakeHelper
) -> FastAPI:
    return build_app(settings, fake_probe, helper_socket=fake_helper.path)


@pytest.fixture()
def config_client(config_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(config_app) as client:
        yield client


@pytest.fixture()
def config_csrf(config_client: TestClient) -> str:
    return login(config_client)


def put_draft(
    client: TestClient, csrf: str, content: str
) -> httpx.Response:
    return client.put(
        f"{API}/config/draft",
        json={"content": content},
        headers={CSRF_HEADER: csrf},
    )


def draft_of(client: TestClient, csrf: str, content: str = DRAFT_CONTENT) -> dict[str, Any]:
    response = put_draft(client, csrf, content)
    assert response.status_code == 200, response.text
    payload = response.json()
    assert isinstance(payload, dict)
    return payload


# ---- GET /config（从 overview 移出，契约不变） ----


def test_effective_config_passthrough(config_client: TestClient, config_csrf: str) -> None:
    response = config_client.get(f"{API}/config")
    assert response.status_code == 200
    assert response.json() == CONFIG_PAYLOAD


def test_config_reads_require_session(
    settings: Settings, fake_probe: FakeProbe, fake_helper: FakeHelper
) -> None:
    app = build_app(settings, fake_probe, helper_socket=fake_helper.path)
    with TestClient(app) as client:
        for path in ("/config", "/config/draft", "/config/revisions"):
            response = client.get(f"{API}{path}")
            assert response.status_code == 401, path
            assert response.json()["error"]["code"] == "unauthenticated"


# ---- 草稿 ----


def test_save_draft_normalizes_and_is_idempotent(
    config_client: TestClient, config_csrf: str, config_app: FastAPI
) -> None:
    first = put_draft(config_client, config_csrf, DRAFT_CONTENT)
    assert first.status_code == 200
    payload = first.json()
    assert set(payload) == {"revision", "sha256", "size", "created_at", "content"}
    assert payload["content"] == NORMALIZED
    assert payload["size"] == len(NORMALIZED.encode("utf-8"))
    assert payload["revision"] == payload["sha256"] == revision_of(NORMALIZED)
    assert payload["created_at"] > 0

    # 同内容不同空白 → 规范化后同 revision；重复保存不新增行、不改 created_at。
    again = put_draft(
        config_client, config_csrf, ' { "capture" : {"interface": "eth1"} } '
    )
    assert again.status_code == 200
    assert again.json()["revision"] == payload["revision"]
    assert again.json()["created_at"] == payload["created_at"]
    assert state_of(config_app).store.count_drafts() == 1


@pytest.mark.parametrize("content", ["", "not json", "[1, 2]", "42", '"text"'])
def test_save_draft_rejects_invalid_content(
    config_client: TestClient, config_csrf: str, content: str
) -> None:
    response = put_draft(config_client, config_csrf, content)
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_draft"
    assert isinstance(error["message"], str)


def test_save_draft_rejects_missing_content(
    config_client: TestClient, config_csrf: str
) -> None:
    response = config_client.put(
        f"{API}/config/draft", json={}, headers={CSRF_HEADER: config_csrf}
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_argument"


def test_save_draft_enforces_48_kib_utf8_limit(
    config_client: TestClient, config_csrf: str
) -> None:
    # 恰好 48 KiB（已规范化）可以保存。
    skeleton = json.dumps({"blob": ""}, indent=2, ensure_ascii=False)
    padding = MAX_DRAFT_BYTES - len(skeleton.encode("utf-8"))
    exact = json.dumps({"blob": "x" * padding}, indent=2, ensure_ascii=False)
    assert len(exact.encode("utf-8")) == MAX_DRAFT_BYTES
    assert put_draft(config_client, config_csrf, exact).status_code == 200

    oversized = exact.replace("x", "y") + " "
    response = put_draft(config_client, config_csrf, oversized)
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_draft"
    assert "49152" in error["message"]
    assert "65536" in error["message"]


def test_save_draft_rejects_normalized_growth(
    config_client: TestClient, config_csrf: str
) -> None:
    # 紧凑写法在 48 KiB 内，但 indent=2 后越界；必须在校验/应用之前就拒绝。
    compact = json.dumps({"blob": "x" * (MAX_DRAFT_BYTES - 13)})
    assert len(compact.encode("utf-8")) < MAX_DRAFT_BYTES
    response = put_draft(config_client, config_csrf, compact)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_draft"


@pytest.mark.parametrize(
    "content",
    [
        # 正文里直接带孤立代理项（Python str 合法，UTF-8 编不动）。
        '{"capture": {"interface": "eth1", "note": "\ud800"}}',
        # 正文是 ASCII，但 JSON 转义解码出代理项，再 ensure_ascii=False 写回。
        '{"capture": {"interface": "eth1", "note": "\\ud800"}}',
    ],
    ids=["raw-surrogate", "escaped-surrogate"],
)
def test_save_draft_rejects_lone_surrogate(
    config_client: TestClient,
    config_csrf: str,
    config_app: FastAPI,
    fake_helper: FakeHelper,
    content: str,
) -> None:
    r"""无法编成 UTF-8 的正文是请求错误（400），不能变成 500。

    ``content.encode("utf-8")`` 对 ``"\ud800"`` 抛 ``UnicodeEncodeError``：
    不拦就是 500 internal_error，UI 只会看到「BFF 坏了」。两种形态都统一到
    ``400 invalid_draft``，且不落盘、不调 helper。
    """

    response = put_draft(config_client, config_csrf, content)
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_draft"
    assert "UTF-8" in error["message"]
    assert "U+D800" in error["message"]
    assert state_of(config_app).store.count_drafts() == 0
    assert fake_helper.calls("config.validate_content") == []


def test_read_draft_404_before_first_save(
    config_client: TestClient, config_csrf: str
) -> None:
    response = config_client.get(f"{API}/config/draft")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "draft_not_found"


def test_read_draft_returns_latest(config_client: TestClient, config_csrf: str) -> None:
    put_draft(config_client, config_csrf, '{"a": 1}')
    second = draft_of(config_client, config_csrf, '{"b": 2}')
    latest = config_client.get(f"{API}/config/draft")
    assert latest.status_code == 200
    assert latest.json() == second


def test_drafts_keep_latest_20(
    config_client: TestClient, config_csrf: str, config_app: FastAPI
) -> None:
    revisions = [
        draft_of(config_client, config_csrf, json.dumps({"n": index}))["revision"]
        for index in range(22)
    ]
    store = state_of(config_app).store
    assert store.count_drafts() == 20
    assert store.get_draft(revisions[0]) is None
    assert store.get_draft(revisions[-1]) is not None


def test_draft_writes_require_csrf(config_client: TestClient, config_csrf: str) -> None:
    missing = config_client.put(f"{API}/config/draft", json={"content": DRAFT_CONTENT})
    assert missing.status_code == 403
    assert missing.json()["error"]["code"] == "csrf_invalid"

    wrong = config_client.put(
        f"{API}/config/draft",
        json={"content": DRAFT_CONTENT},
        headers={CSRF_HEADER: "nope"},
    )
    assert wrong.status_code == 403
    assert wrong.json()["error"]["code"] == "csrf_invalid"


# ---- 校验 ----


def test_validate_by_content_calls_helper(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    content = json.dumps({"capture": {"interface": "eth1"}})
    response = config_client.post(
        f"{API}/config/validate",
        json={"content": content},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 200
    assert response.json() == {
        "revision": revision_of(content),
        "valid": True,
        "exit_code": 0,
        "stderr_tail": "",
    }
    params = fake_helper.params_of("config.validate_content")
    assert params == [{"content": content}]


def test_validate_by_revision_uses_draft(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    draft = draft_of(config_client, config_csrf)
    response = config_client.post(
        f"{API}/config/validate",
        json={"revision": draft["revision"]},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 200
    assert response.json()["revision"] == draft["revision"]
    assert fake_helper.params_of("config.validate_content") == [
        {"content": draft["content"]}
    ]


def test_validate_reports_probe_rejection_as_data(
    config_client: TestClient, config_csrf: str
) -> None:
    # probe 的 --check-config 退出 2 不是 helper 错误：BFF 200 + valid=false。
    response = config_client.post(
        f"{API}/config/validate",
        json={"content": "{}"},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["valid"] is False
    assert payload["exit_code"] == 2
    assert "capture.interface" in payload["stderr_tail"]


@pytest.mark.parametrize(
    "body",
    [{}, {"content": "{}", "revision": REVISION_A}],
)
def test_validate_requires_exactly_one_argument(
    config_client: TestClient, config_csrf: str, body: dict[str, Any]
) -> None:
    response = config_client.post(
        f"{API}/config/validate", json=body, headers={CSRF_HEADER: config_csrf}
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_argument"


def test_validate_unknown_revision_is_404(
    config_client: TestClient, config_csrf: str
) -> None:
    response = config_client.post(
        f"{API}/config/validate",
        json={"revision": REVISION_A},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "draft_not_found"


def test_validate_rejects_content_that_overflows_helper_frame(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    # 约 40 KiB 的草稿正文里全是需要转义的 \"，编成 helper 帧会超过 64 KiB；
    # 这种情况必须在 BFF 就拒（400 invalid_draft），而不是把帧送给 helper 被 413。
    content = json.dumps({"blob": '"' * 20000}, indent=2, ensure_ascii=False)
    assert len(content.encode("utf-8")) < MAX_DRAFT_BYTES
    draft = draft_of(config_client, config_csrf, content)
    response = config_client.post(
        f"{API}/config/validate",
        json={"revision": draft["revision"]},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_draft"
    assert "helper frame" in error["message"]
    assert fake_helper.calls("config.validate_content") == []


def test_helper_content_limit_maps_to_invalid_draft(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    """helper 的 max_content_bytes 可能小于 1 MiB（运维调低帧上限）。

    BFF 不去猜 helper 的运行时上限：helper 回 ``invalid_content`` 就映射成
    ``400 invalid_draft``，detail 保留 helper code/message，不落盘、不静默截断。
    """

    message = "content must be at most 32768 bytes, got 40000"
    fake_helper.errors["config.validate_content"] = ("invalid_content", message)
    response = config_client.post(
        f"{API}/config/validate",
        json={"content": DRAFT_CONTENT},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_draft"
    assert error["message"] == message
    assert error["detail"]["helper_code"] == "invalid_content"
    assert error["detail"]["helper_message"] == message


def test_boundary_draft_passes_helper_frame_and_content_gates(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    """恰好 48 KiB 的正文必须能同时过 BFF 闸门与 helper 的帧/内容上限。

    helper 的 ``max_content_bytes`` 由它的帧上限推导（可能 < 1 MiB），默认 64 KiB 帧下
    仍大于 48 KiB。这里把「BFF 上限 + 16 KiB 余量 = helper 帧上限」写成断言，防止以后
    把 MAX_DRAFT_BYTES 调大后正文在 helper 侧才被拒。
    """

    assert MAX_DRAFT_BYTES == config_routes.MAX_DRAFT_BYTES
    assert MAX_REQUEST_FRAME_BYTES - MAX_DRAFT_BYTES == 16 * 1024
    skeleton = json.dumps({"blob": ""}, indent=2, ensure_ascii=False)
    padding = MAX_DRAFT_BYTES - len(skeleton.encode("utf-8"))
    exact = json.dumps({"blob": "x" * padding}, indent=2, ensure_ascii=False)
    assert len(exact.encode("utf-8")) == MAX_DRAFT_BYTES

    draft = draft_of(config_client, config_csrf, exact)
    response = config_client.post(
        f"{API}/config/validate",
        json={"revision": draft["revision"]},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 200, response.text
    assert response.json()["valid"] is True
    sent = fake_helper.params_of("config.validate_content")
    assert len(sent) == 1
    assert len(sent[0]["content"].encode("utf-8")) == MAX_DRAFT_BYTES


def test_validate_config_invalid_maps_to_422_with_stderr(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    message = "probe --check-config rejected the new content (exit 2): bad capture"
    fake_helper.errors["config.validate_content"] = ("config_invalid", message)
    response = config_client.post(
        f"{API}/config/validate",
        json={"content": DRAFT_CONTENT},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "config_invalid"
    assert error["message"] == message
    assert error["detail"]["stderr_tail"] == message
    assert error["detail"]["helper_code"] == "config_invalid"


def test_validate_invalid_params_maps_to_400(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    message = "content must be a string"
    fake_helper.errors["config.validate_content"] = ("invalid_params", message)
    response = config_client.post(
        f"{API}/config/validate",
        json={"content": DRAFT_CONTENT},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_argument"
    assert error["message"] == message
    assert error["detail"] == {"helper_code": "invalid_params", "helper_message": message}


def test_validate_path_not_allowed_maps_to_400(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    # helper 把越出白名单的路径当参数错（不是 helper 故障）：不能落到默认 502。
    message = "revision path escapes /var/lib/probe/revisions"
    fake_helper.errors["config.validate_content"] = ("path_not_allowed", message)
    response = config_client.post(
        f"{API}/config/validate",
        json={"content": DRAFT_CONTENT},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_argument"
    assert error["message"] == message
    assert error["detail"] == {
        "helper_code": "path_not_allowed",
        "helper_message": message,
    }


def test_validate_unknown_helper_error_maps_to_502(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    fake_helper.errors["config.validate_content"] = (
        "upstream_failed",
        "probe --check-config exited with 127: not found",
    )
    response = config_client.post(
        f"{API}/config/validate",
        json={"content": DRAFT_CONTENT},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 502
    error = response.json()["error"]
    assert error["code"] == "helper_error"
    assert error["detail"]["helper_code"] == "upstream_failed"


def test_validate_rejects_lone_surrogate(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    """validate 的正文同样可能编不成 UTF-8：必须是 400 invalid_draft，不是 500。"""

    response = config_client.post(
        f"{API}/config/validate",
        json={"content": '{"capture": {"interface": "\ud800"}}'},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_draft"
    assert "UTF-8" in error["message"]
    assert "U+D800" in error["message"]
    assert fake_helper.calls("config.validate_content") == []


def test_validate_accepts_escaped_surrogate_as_plain_text(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    """边界：``\\ud800`` 转义拼成的正文是 ASCII 文本，能完整运给 helper，不拦。

    BFF 只拒绝自己都无法编成 UTF-8 的正文；这种文本的内容是否合法由 probe 判，
    BFF 不提前替 probe 发誓。
    """

    content = '{"capture": {"interface": "\\ud800"}}'
    response = config_client.post(
        f"{API}/config/validate",
        json={"content": content},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 200, response.text
    assert response.json()["revision"] == revision_of(content)
    assert fake_helper.params_of("config.validate_content") == [{"content": content}]


def test_validate_requires_csrf(config_client: TestClient, config_csrf: str) -> None:
    response = config_client.post(
        f"{API}/config/validate", json={"content": DRAFT_CONTENT}
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_invalid"


# ---- 应用 / revisions / 回滚 ----


def test_apply_uses_draft_and_keeps_it(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    draft = draft_of(config_client, config_csrf)
    response = config_client.post(
        f"{API}/config/apply",
        json={
            "revision": draft["revision"],
            "expected_revision": "c" * 64,
            "restart": True,
        },
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["draft_revision"] == draft["revision"]
    assert payload["revision"] == revision_of(draft["content"])
    assert payload["restarted"] is True
    assert payload["previous_revision"] == ""
    assert fake_helper.params_of("config.apply") == [
        {
            "content": draft["content"],
            "restart": True,
            "expected_revision": "c" * 64,
        }
    ]
    # 应用成功后草稿仍在（便于再校验/回滚展示）。
    assert config_client.get(f"{API}/config/draft").status_code == 200


def test_apply_omits_empty_expected_revision(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    """空串 = 「无基线」：省略字段，不送空串。

    W6 把 ``revisions.active``（可能是空串）直接当 expected_revision 传。helper 新语义
    把 ``""`` 当作「目标不存在」，老版本则当非法 revision（400 invalid_params）；两代
    都接受「省略字段」，所以 BFF 只省略、不送空串（写入口径见 AC-76 与 UI 的 mock）。
    """

    draft = draft_of(config_client, config_csrf)
    response = config_client.post(
        f"{API}/config/apply",
        json={
            "revision": draft["revision"],
            "expected_revision": "",
            "restart": False,
        },
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 200
    assert fake_helper.params_of("config.apply") == [
        {"content": draft["content"], "restart": False}
    ]


def test_apply_forwards_nonempty_expected_revision_verbatim(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    """非空 expected_revision 原样透传：格式权威是 helper，BFF 不重写也不预判。"""

    fake_helper.errors["config.apply"] = (
        "invalid_params",
        "expected_revision must be 64 lowercase hex characters",
    )
    draft = draft_of(config_client, config_csrf)
    response = config_client.post(
        f"{API}/config/apply",
        json={
            "revision": draft["revision"],
            "expected_revision": "ABCDEF",
            "restart": False,
        },
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_argument"
    assert error["detail"]["helper_code"] == "invalid_params"
    assert fake_helper.params_of("config.apply") == [
        {"content": draft["content"], "restart": False, "expected_revision": "ABCDEF"}
    ]


def test_apply_unknown_draft_is_404(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    response = config_client.post(
        f"{API}/config/apply",
        json={"revision": REVISION_A, "restart": False},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "draft_not_found"
    assert fake_helper.calls("config.apply") == []


def test_apply_revision_conflict_maps_to_409(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    draft = draft_of(config_client, config_csrf)
    message = f"expected revision {'d' * 64} does not match the current revision (none)"
    fake_helper.errors["config.apply"] = ("revision_conflict", message)
    response = config_client.post(
        f"{API}/config/apply",
        json={"revision": draft["revision"], "restart": False},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 409
    error = response.json()["error"]
    assert error["code"] == "revision_conflict"
    assert error["message"] == message
    assert error["detail"]["helper_code"] == "revision_conflict"


def test_apply_restart_failure_reports_applied(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    draft = draft_of(config_client, config_csrf)
    message = (
        f"config applied as revision {revision_of(draft['content'])} "
        "but restart failed: systemctl restart probe.service exited with 1: boom"
    )
    fake_helper.errors["config.apply"] = ("upstream_failed", message)
    response = config_client.post(
        f"{API}/config/apply",
        json={"revision": draft["revision"], "restart": True},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 502
    error = response.json()["error"]
    assert error["code"] == "helper_error"
    assert error["message"] == message
    assert error["detail"]["applied"] is True
    assert error["detail"]["helper_code"] == "upstream_failed"


def test_apply_write_failure_does_not_claim_applied(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    draft = draft_of(config_client, config_csrf)
    fake_helper.errors["config.apply"] = (
        "upstream_failed",
        "cannot write /xbits/etc/probe.json: no space left on device",
    )
    response = config_client.post(
        f"{API}/config/apply",
        json={"revision": draft["revision"], "restart": True},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 502
    error = response.json()["error"]
    assert error["code"] == "helper_error"
    assert "applied" not in error["detail"]


def test_apply_busy_maps_to_409(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    draft = draft_of(config_client, config_csrf)
    fake_helper.errors["config.apply"] = (
        "apply_busy",
        "another config apply is in progress",
    )
    response = config_client.post(
        f"{API}/config/apply",
        json={"revision": draft["revision"], "restart": False},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 409
    error = response.json()["error"]
    assert error["code"] == "helper_error"
    assert error["detail"]["helper_code"] == "apply_busy"


def test_apply_unsupported_maps_to_501(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    draft = draft_of(config_client, config_csrf)
    message = "config.apply is disabled; set HELPER_ALLOW_CONFIG_APPLY=1 to enable"
    fake_helper.errors["config.apply"] = ("unsupported", message)
    response = config_client.post(
        f"{API}/config/apply",
        json={"revision": draft["revision"], "restart": False},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 501
    error = response.json()["error"]
    assert error["code"] == "helper_unsupported"
    assert error["message"] == message


def test_apply_requires_csrf(config_client: TestClient, config_csrf: str) -> None:
    response = config_client.post(
        f"{API}/config/apply", json={"revision": REVISION_A, "restart": False}
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_invalid"


def test_revisions_passthrough(
    config_client: TestClient, config_csrf: str
) -> None:
    response = config_client.get(f"{API}/config/revisions")
    assert response.status_code == 200
    assert response.json() == default_result("config.revisions", {})


def test_rollback_passthrough(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    response = config_client.post(
        f"{API}/config/revisions/{REVISION_A}/rollback",
        json={"restart": True},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["rolled_back_from"] == REVISION_A
    assert payload["restarted"] is True
    assert fake_helper.params_of("config.rollback") == [
        {"revision": REVISION_A, "restart": True}
    ]


def test_rollback_unknown_revision_maps_to_400(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    # helper 对「格式合法但没有备份」的 revision 回 invalid_params(400)。
    message = f"unknown revision {REVISION_A}: no backup under /xbits/etc/.revisions"
    fake_helper.errors["config.rollback"] = ("invalid_params", message)
    response = config_client.post(
        f"{API}/config/revisions/{REVISION_A}/rollback",
        json={"restart": False},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_argument"
    assert error["message"] == message
    assert error["detail"] == {"helper_code": "invalid_params", "helper_message": message}


def test_rollback_restart_failure_reports_applied(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    message = (
        f"config applied as revision {'e' * 64} but restart failed: "
        "systemctl restart probe.service timed out"
    )
    fake_helper.errors["config.rollback"] = ("upstream_failed", message)
    response = config_client.post(
        f"{API}/config/revisions/{REVISION_A}/rollback",
        json={"restart": True},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 502
    error = response.json()["error"]
    assert error["message"] == message
    assert error["detail"]["applied"] is True


@pytest.mark.parametrize(
    "revision",
    ["A" * 64, "a" * 63, "a" * 65, "z" * 64, "not-a-revision"],
)
def test_rollback_rejects_bad_revision_format(
    config_client: TestClient,
    config_csrf: str,
    fake_helper: FakeHelper,
    revision: str,
) -> None:
    response = config_client.post(
        f"{API}/config/revisions/{revision}/rollback",
        json={"restart": False},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_argument"
    assert "64 lowercase hex" in error["message"]
    assert fake_helper.calls("config.rollback") == []


def test_rollback_requires_csrf(
    config_client: TestClient, config_csrf: str
) -> None:
    response = config_client.post(
        f"{API}/config/revisions/{REVISION_A}/rollback", json={"restart": False}
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_invalid"


# ---- 重启 ----


def test_restart_probe_passthrough(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    response = config_client.post(
        f"{API}/system/restart", json={}, headers={CSRF_HEADER: config_csrf}
    )
    assert response.status_code == 200
    assert response.json() == {
        "unit": "probe.service",
        "exit_code": 0,
        "stderr_tail": "",
    }
    assert fake_helper.calls("system.restart_probe")[0]["params"] == {}


def test_restart_unsupported_maps_to_501(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    message = "system.restart_probe is disabled; set HELPER_ALLOW_RESTART=1 to enable"
    fake_helper.errors["system.restart_probe"] = ("unsupported", message)
    response = config_client.post(
        f"{API}/system/restart", json={}, headers={CSRF_HEADER: config_csrf}
    )
    assert response.status_code == 501
    error = response.json()["error"]
    assert error["code"] == "helper_unsupported"
    assert error["message"] == message


def test_restart_requires_csrf(config_client: TestClient, config_csrf: str) -> None:
    response = config_client.post(f"{API}/system/restart", json={})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_invalid"


# ---- helper 传输错误 ----


def test_helper_upstream_timeout_maps_to_504(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    """helper 的子进程超时是 ``upstream_timeout``（probe --check-config 太慢）。

    它必须在 ``_HELPER_ERROR_MAP`` 里登记成 504；落到默认 502 会让 UI 把可重试的
    「上游慢」当成 helper 故障。
    """

    message = "probe --check-config timed out after 10.0s"
    fake_helper.errors["config.validate_content"] = ("upstream_timeout", message)
    response = config_client.post(
        f"{API}/config/validate",
        json={"content": DRAFT_CONTENT},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 504
    error = response.json()["error"]
    assert error["code"] == "helper_timeout"
    assert error["message"] == message
    assert error["detail"] == {
        "helper_code": "upstream_timeout",
        "helper_message": message,
    }


def test_apply_upstream_timeout_maps_to_504_without_applied(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    """apply 的 ``upstream_timeout`` 同样 504，且不得像 restart 失败那样标 applied。"""

    message = "systemctl restart probe.service timed out after 10.0s"
    fake_helper.errors["config.apply"] = ("upstream_timeout", message)
    draft = draft_of(config_client, config_csrf)
    response = config_client.post(
        f"{API}/config/apply",
        json={"revision": draft["revision"], "restart": True},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 504
    error = response.json()["error"]
    assert error["code"] == "helper_timeout"
    assert error["detail"]["helper_code"] == "upstream_timeout"
    assert "applied" not in error["detail"]


def test_helper_offline_maps_to_503(
    settings: Settings, fake_probe: FakeProbe, fake_helper: FakeHelper
) -> None:
    # 同一个短目录下的不存在 socket（路径长度不会撞 AF_UNIX 限制）。
    missing = f"{fake_helper.path}.absent"
    app = build_app(settings, fake_probe, helper_socket=missing)
    with TestClient(app) as client:
        csrf = login(client)
        response = client.post(
            f"{API}/config/validate",
            json={"content": DRAFT_CONTENT},
            headers={CSRF_HEADER: csrf},
        )
        assert response.status_code == 503
        error = response.json()["error"]
        assert error["code"] == "helper_unavailable"
        assert error["detail"]["socket"] == missing

        restart = client.post(f"{API}/system/restart", headers={CSRF_HEADER: csrf})
        assert restart.status_code == 503
        assert restart.json()["error"]["code"] == "helper_unavailable"


def test_helper_timeout_maps_to_504(
    settings: Settings, fake_probe: FakeProbe, fake_helper: FakeHelper
) -> None:
    fake_helper.delay_s = 0.6
    app = build_app(
        settings,
        fake_probe,
        helper_socket=fake_helper.path,
        helper_timeout_s=0.15,
    )
    with TestClient(app) as client:
        csrf = login(client)
        started = time.monotonic()
        response = client.post(f"{API}/system/restart", headers={CSRF_HEADER: csrf})
        elapsed = time.monotonic() - started
    assert response.status_code == 504
    assert response.json()["error"]["code"] == "helper_timeout"
    assert elapsed < 3  # 用配置的 0.15s，而不是默认 10s


def test_helper_garbage_response_maps_to_502(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    fake_helper.raw_response = b"not a json frame\n"
    response = config_client.get(f"{API}/config/revisions")
    assert response.status_code == 502
    error = response.json()["error"]
    assert error["code"] == "helper_error"
    assert "invalid helper response" in error["message"]


def test_helper_dropped_connection_maps_to_502(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    fake_helper.drop_response = True
    response = config_client.get(f"{API}/config/revisions")
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "helper_error"


# ---- 脱敏 token 防护（W25 / AC-95） ---------------------------------------
#
# probe 的 `GET /api/v1/config/effective` 把 `api.token` 脱敏成 `<redacted>`。
# 把这份正文原样回存/校验/应用，就是用占位符覆盖真实 token；三条路径都必须在
# 落库与调 helper 之前 400 invalid_draft。

REDACTED_CONTENT = json.dumps(
    {"capture": {"interface": "eth1"}, "api": {"token": config_routes.REDACTED_TOKEN}}
)
REAL_TOKEN_CONTENT = json.dumps(
    {"capture": {"interface": "eth1"}, "api": {"token": "real-token-value"}}
)


def seed_draft(config_app: FastAPI, content: str) -> str:
    """直接写库模拟「升级前保存的草稿」（PUT 现在会拒，不能再造这种行）。"""

    normalized = json.dumps(json.loads(content), indent=2, ensure_ascii=False)
    revision = revision_of(normalized)
    state_of(config_app).store.put_draft(
        revision=revision,
        content=normalized,
        sha256=revision,
        size=len(normalized.encode("utf-8")),
        created_at=int(time.time()),
    )
    return revision


def assert_redacted_rejected(response: httpx.Response) -> None:
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "invalid_draft"
    assert error["message"] == config_routes.REDACTED_TOKEN_MESSAGE
    assert "<redacted>" in error["message"]
    # 消息必须给出下一步：重新输入真 token，或删掉这个字段。
    assert "re-enter the real token" in error["message"]
    assert "remove the api.token field" in error["message"]


def test_save_draft_rejects_redacted_token(
    config_client: TestClient,
    config_csrf: str,
    config_app: FastAPI,
    fake_helper: FakeHelper,
) -> None:
    response = put_draft(config_client, config_csrf, REDACTED_CONTENT)
    assert_redacted_rejected(response)
    # 不落库、不调 helper（草稿路径本来也不调，但顺序错误可能先落库）。
    assert state_of(config_app).store.count_drafts() == 0
    assert fake_helper.requests == []


def test_validate_rejects_redacted_token_by_content(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    response = config_client.post(
        f"{API}/config/validate",
        json={"content": REDACTED_CONTENT},
        headers={CSRF_HEADER: config_csrf},
    )
    assert_redacted_rejected(response)
    assert fake_helper.calls("config.validate_content") == []


def test_validate_rejects_redacted_token_in_existing_draft(
    config_client: TestClient,
    config_csrf: str,
    config_app: FastAPI,
    fake_helper: FakeHelper,
) -> None:
    # 升级前存下的草稿可能带脱敏 token：校验也必须拒，不能送给 probe。
    revision = seed_draft(config_app, REDACTED_CONTENT)
    response = config_client.post(
        f"{API}/config/validate",
        json={"revision": revision},
        headers={CSRF_HEADER: config_csrf},
    )
    assert_redacted_rejected(response)
    assert fake_helper.calls("config.validate_content") == []


def test_apply_rejects_redacted_token_in_draft(
    config_client: TestClient,
    config_csrf: str,
    config_app: FastAPI,
    fake_helper: FakeHelper,
) -> None:
    revision = seed_draft(config_app, REDACTED_CONTENT)
    response = config_client.post(
        f"{API}/config/apply",
        json={"revision": revision, "restart": True},
        headers={CSRF_HEADER: config_csrf},
    )
    assert_redacted_rejected(response)
    # 关键：非法占位符绝不能落盘（helper 的 config.apply 一次都不能被调用）。
    assert fake_helper.calls("config.apply") == []


def test_non_redacted_token_is_still_accepted(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    """只有脱敏占位符被拦：真实 token（以及其它任何值）照常保存/校验/应用。"""

    draft = draft_of(config_client, config_csrf, REAL_TOKEN_CONTENT)
    assert json.loads(draft["content"])["api"]["token"] == "real-token-value"

    validate = config_client.post(
        f"{API}/config/validate",
        json={"revision": draft["revision"]},
        headers={CSRF_HEADER: config_csrf},
    )
    assert validate.status_code == 200, validate.text
    assert fake_helper.params_of("config.validate_content") == [{"content": draft["content"]}]

    apply = config_client.post(
        f"{API}/config/apply",
        json={"revision": draft["revision"], "restart": False},
        headers={CSRF_HEADER: config_csrf},
    )
    assert apply.status_code == 200, apply.text
    assert apply.json()["draft_revision"] == draft["revision"]
    assert fake_helper.params_of("config.apply") == [
        {"content": draft["content"], "restart": False}
    ]


@pytest.mark.parametrize(
    "content",
    ["not json at all", "[1, 2]", '"plain text"'],
    ids=["not-json", "json-list", "json-string"],
)
def test_validate_leaves_non_object_json_to_probe(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper, content: str
) -> None:
    """脱敏检查只针对 JSON 对象：非对象/非 JSON 原样送 probe，由 probe 判内容。"""

    response = config_client.post(
        f"{API}/config/validate",
        json={"content": content},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 200, response.text
    assert fake_helper.params_of("config.validate_content") == [{"content": content}]


# ---- QA P2：NaN/Infinity/超长整数不是合法 JSON，统一 400 invalid_draft ----

_HUGE_INT = "9" * 5000


@pytest.mark.parametrize(
    ("content", "needle"),
    [
        ('{"capture": {"threshold": NaN}}', "NaN"),
        ('{"capture": {"threshold": Infinity}}', "Infinity"),
        ('{"capture": {"threshold": -Infinity}}', "Infinity"),
        # 1e400 在 json.loads 里静默溢出成 inf：allow_nan=False 兜住。
        ('{"capture": {"threshold": 1e400}}', "Out of range"),
        # 超过 int 转换上限（默认 4300 位）：json.loads 抛 ValueError 而不是 JSONDecodeError。
        # 不同 Python 版本的报错文本不同（"Exceeds the limit ..." / JSONDecodeError），
        # 所以只锁「统一 400 invalid_draft + message 说清 JSON 不合法」。
        (f'{{"capture": {{"limit": {_HUGE_INT}}}}}', "valid JSON"),
    ],
)
def test_save_draft_rejects_non_json_numbers(
    config_client: TestClient,
    config_csrf: str,
    config_app: FastAPI,
    fake_helper: FakeHelper,
    content: str,
    needle: str,
) -> None:
    response = put_draft(config_client, config_csrf, content)
    assert response.status_code == 400, response.text
    error = response.json()["error"]
    assert error["code"] == "invalid_draft"
    assert needle in error["message"]
    # 不落盘、不送 helper：非法 JSON 不能进草稿，也不能让 probe 去判。
    assert state_of(config_app).store.count_drafts() == 0
    assert fake_helper.calls("config.validate_content") == []


@pytest.mark.parametrize(
    "content",
    [
        '{"capture": {"threshold": NaN}}',
        f'{{"capture": {{"limit": {_HUGE_INT}}}}}',
    ],
)
def test_validate_rejects_non_json_numbers_by_content(
    config_client: TestClient,
    config_csrf: str,
    fake_helper: FakeHelper,
    content: str,
) -> None:
    """validate 的 inline content 同样走严格解析：不得 500，也不得把 NaN 送给 helper。"""

    response = config_client.post(
        f"{API}/config/validate",
        json={"content": content},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 400, response.text
    assert response.json()["error"]["code"] == "invalid_draft"
    assert fake_helper.calls("config.validate_content") == []


def test_validate_leaves_plain_syntax_errors_to_probe(
    config_client: TestClient, config_csrf: str, fake_helper: FakeHelper
) -> None:
    """语法错误仍归 probe 判（照常送 helper），本次只收紧「不可能合法」的数值。"""

    response = config_client.post(
        f"{API}/config/validate",
        json={"content": "{not json"},
        headers={CSRF_HEADER: config_csrf},
    )
    assert response.status_code == 200
    assert len(fake_helper.calls("config.validate_content")) == 1
