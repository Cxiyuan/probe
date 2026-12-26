"""BFF 操作审计（T-43）：记录口径、查询过滤、不泄密、写失败不影响原请求。

口径（见 ``manger/app.py`` 的 ``audit_writes`` 中间件）：

- 只记写方法（POST/PUT/PATCH/DELETE），GET 天然排除（含 SSE ``/logs/stream``）；
- 只记**已登记**的写路径：固定表 method+path 全等，加 `/rules/<一段>`（PUT/DELETE）与
  `/config/revisions/<一段>/rollback`（POST）两条受限正则；其它路径（含多一段的子路径、
  方法不对的 404/405）一律不落库，没有 `http.<method>` 兜底；
- 记录字段是白名单：ts/actor/method/path(无 query)/status/client_ip/result/action；
  请求体、Cookie、CSRF token、Authorization 一律不落库；
- 结果分类：2xx/3xx=ok、401/403=denied、其余 4xx=failed、5xx=error；
- 审计写失败只记 warning，原请求的响应不变。
"""

from __future__ import annotations

import dataclasses
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger import app as app_module
from manger.app import audit_action, audit_result, run_maintenance
from manger.routes.deps import AppState, state_of
from manger.store import AUDIT_RETENTION_S, StateStore
from tests.conftest import ADMIN_PASSWORD, API, CSRF_HEADER

RULE_BODY: dict[str, Any] = {
    "src_ip": "10.1.2.3",
    "dst_ip": "any",
    "dst_port": "any",
    "proto": "any",
}

AUDIT_FIELDS = frozenset(
    {
        "id",
        "ts_ms",
        "actor",
        "method",
        "path",
        "status",
        "result",
        "action",
        "client_ip",
    }
)


def append_event(
    state: AppState,
    *,
    ts_ms: int = 1_000,
    actor: str = "admin",
    method: str = "POST",
    path: str = "/api/ui/v1/rules",
    status: int = 200,
    client_ip: str = "127.0.0.1",
    result: str = "ok",
    action: str = "rules.create",
) -> int:
    """直接写一条审计事件：查询/保留期用例不依赖中间件的时序。"""

    return state.store.append_audit(
        ts_ms=ts_ms,
        actor=actor,
        method=method,
        path=path,
        status=status,
        client_ip=client_ip,
        result=result,
        action=action,
    )


def events_of(client: TestClient, **params: str | int) -> list[dict[str, Any]]:
    response = client.get(f"{API}/audit", params=params)
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["count"] == len(payload["events"])
    return payload["events"]


# ---- 记录口径：谁、对什么、结果 ----


def test_login_failure_is_audited(client: TestClient, app: FastAPI) -> None:
    response = client.post(f"{API}/auth/login", json={"password": "not-the-password"})
    assert response.status_code == 401

    # 登录失败后没有会话，查询端点会是 401，所以直接读 store。
    [event] = state_of(app).store.list_audit(limit=10)
    assert event.action == "auth.login"
    assert event.actor == "anonymous"
    assert event.method == "POST"
    assert event.path == f"{API}/auth/login"
    assert event.status == 401
    assert event.result == "denied"
    assert event.client_ip == "testclient"


def test_login_success_is_audited_as_admin(client: TestClient, app: FastAPI) -> None:
    state = state_of(app)
    response = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 200

    [event] = events_of(client, action="auth.login", limit=10)
    # 登录在本请求里才建立会话：actor 按刚认证成功的管理员记，不是 anonymous。
    assert event["actor"] == state.settings.admin_username
    assert event["status"] == 200
    assert event["result"] == "ok"


def test_logout_keeps_session_actor(client: TestClient, app: FastAPI, csrf: str) -> None:
    # csrf 夹具已登录；logout 自己会删会话行，actor 必须在处理器之前取到。
    response = client.post(f"{API}/auth/logout", headers={CSRF_HEADER: csrf})
    assert response.status_code == 200

    # logout 已删会话，查询端点会 401，所以直接读 store。
    [event] = state_of(app).store.list_audit(limit=10, action="auth.logout")
    assert event.actor == state_of(app).settings.admin_username
    assert event.status == 200
    assert event.result == "ok"


def test_rule_delete_denied_and_allowed_are_audited(
    client: TestClient, app: FastAPI, csrf: str
) -> None:
    created = client.post(f"{API}/rules", json=RULE_BODY, headers={CSRF_HEADER: csrf})
    assert created.status_code == 201
    rule_id = created.json()["rule"]["id"]

    denied = client.delete(f"{API}/rules/{rule_id}")
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "csrf_invalid"

    allowed = client.delete(f"{API}/rules/{rule_id}", headers={CSRF_HEADER: csrf})
    assert allowed.status_code == 200

    events = events_of(client, action="rules.delete", limit=10)
    assert [(item["status"], item["result"]) for item in events] == [
        (200, "ok"),
        (403, "denied"),
    ]
    # path 只有路由模板前的真实路径，不含 query/请求体。
    assert events[0]["path"] == f"{API}/rules/{rule_id}"
    assert events[0]["method"] == "DELETE"


def test_config_apply_error_is_audited(
    client: TestClient, app: FastAPI, csrf: str
) -> None:
    draft = client.put(
        f"{API}/config/draft",
        json={"content": '{"capture": {"interface": "eth1"}}'},
        headers={CSRF_HEADER: csrf},
    )
    assert draft.status_code == 200
    revision = draft.json()["revision"]

    # 测试环境没有 root helper socket → 503 helper_unavailable（5xx 归 error）。
    applied = client.post(
        f"{API}/config/apply",
        json={"revision": revision, "restart": False},
        headers={CSRF_HEADER: csrf},
    )
    assert applied.status_code == 503
    assert applied.json()["error"]["code"] == "helper_unavailable"

    [event] = events_of(client, action="config.apply", limit=10)
    assert event["status"] == 503
    assert event["result"] == "error"
    assert event["actor"] == state_of(app).settings.admin_username


def test_unknown_write_path_is_not_audited(
    client: TestClient, app: FastAPI, csrf: str
) -> None:
    # 未登记的写路径不落库：否则本机任意进程用 404/415 就能把 90 天审计表灌满。
    before = state_of(app).store.count_audit()
    response = client.post(f"{API}/nope", json={"a": 1})
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert state_of(app).store.count_audit() == before
    # 表里只有 csrf 夹具那一次登录，没有 404 写路径的任何花样。
    assert {row.action for row in state_of(app).store.list_audit(limit=50)} == {
        "auth.login"
    }


def test_unregistered_write_subpaths_are_not_audited(
    client: TestClient, app: FastAPI, csrf: str
) -> None:
    # 前缀放行会把不存在的子路径也灌进审计表：这里逐条锁死「不落库」。
    before = state_of(app).store.count_audit()

    extra_segment = client.put(
        f"{API}/rules/7/extra", json=RULE_BODY, headers={CSRF_HEADER: csrf}
    )
    assert extra_segment.status_code == 404
    assert extra_segment.json()["error"]["code"] == "not_found"

    # 缺 /rollback 的 revisions 子路径也是未登记。
    missing_rollback = client.post(
        f"{API}/config/revisions/{'a' * 64}",
        json={"restart": False},
        headers={CSRF_HEADER: csrf},
    )
    assert missing_rollback.status_code == 404

    extra_rollback = client.post(
        f"{API}/config/revisions/{'a' * 64}/rollback/extra",
        json={"restart": False},
        headers={CSRF_HEADER: csrf},
    )
    assert extra_rollback.status_code == 404

    # 方法不对的固定路径同样不算已登记（405 不是写路径白名单）。
    wrong_method = client.delete(f"{API}/rules", headers={CSRF_HEADER: csrf})
    assert wrong_method.status_code == 405
    assert wrong_method.json()["error"]["code"] == "method_not_allowed"

    wrong_restart = client.put(f"{API}/system/restart", headers={CSRF_HEADER: csrf})
    assert wrong_restart.status_code == 405

    # QA P2：参数形状不对的动态族也不落库（rule id 必须数字、revision 必须 64 位小写 hex）。
    # 非数字 rule id 会先撞上路径参数校验（400 invalid_argument），一样不是可审计对象。
    bad_rule_id = client.put(
        f"{API}/rules/foo", json=RULE_BODY, headers={CSRF_HEADER: csrf}
    )
    assert bad_rule_id.status_code == 400
    assert bad_rule_id.json()["error"]["code"] == "invalid_argument"
    bad_rule_delete = client.delete(f"{API}/rules/foo", headers={CSRF_HEADER: csrf})
    assert bad_rule_delete.status_code == 400
    assert bad_rule_delete.json()["error"]["code"] == "invalid_argument"
    bad_revision = client.post(
        f"{API}/config/revisions/foo/rollback",
        json={"restart": False},
        headers={CSRF_HEADER: csrf},
    )
    assert bad_revision.status_code == 400
    assert bad_revision.json()["error"]["code"] == "invalid_argument"
    short_revision = client.post(
        f"{API}/config/revisions/{'a' * 63}/rollback",
        json={"restart": False},
        headers={CSRF_HEADER: csrf},
    )
    assert short_revision.status_code == 400

    assert state_of(app).store.count_audit() == before
    # 只有夹具的登录一条：404/405 的写路径一条都没插进去。
    assert {row.action for row in state_of(app).store.list_audit(limit=50)} == {
        "auth.login"
    }


def test_registered_dynamic_write_paths_are_audited(
    client: TestClient, app: FastAPI, csrf: str
) -> None:
    # 受限正则命中的真实动态路径照常留痕（不是只放行固定表）。
    created = client.post(f"{API}/rules", json=RULE_BODY, headers={CSRF_HEADER: csrf})
    assert created.status_code == 201
    rule_id = created.json()["rule"]["id"]

    updated = client.put(
        f"{API}/rules/{rule_id}",
        json={**RULE_BODY, "proto": "tcp"},
        headers={CSRF_HEADER: csrf},
    )
    assert updated.status_code == 200
    removed = client.delete(f"{API}/rules/{rule_id}", headers={CSRF_HEADER: csrf})
    assert removed.status_code == 200

    # rollback 的 sha 是动态段：测试环境没有 root helper → 503，但仍应留痕。
    revision = "b" * 64
    rollback = client.post(
        f"{API}/config/revisions/{revision}/rollback",
        json={"restart": False},
        headers={CSRF_HEADER: csrf},
    )
    assert rollback.status_code == 503
    assert rollback.json()["error"]["code"] == "helper_unavailable"

    rows = state_of(app).store.list_audit(limit=10)
    assert [(row.action, row.path, row.result) for row in rows] == [
        (
            "config.rollback",
            f"{API}/config/revisions/{revision}/rollback",
            "error",
        ),
        ("rules.delete", f"{API}/rules/{rule_id}", "ok"),
        ("rules.update", f"{API}/rules/{rule_id}", "ok"),
        ("rules.create", f"{API}/rules", "ok"),
        # csrf 夹具的登录：唯一一条非本轮写入的记录。
        ("auth.login", f"{API}/auth/login", "ok"),
    ]


def test_get_requests_are_not_audited(client: TestClient, app: FastAPI, csrf: str) -> None:
    before = state_of(app).store.count_audit()
    assert client.get(f"{API}/overview").status_code == 200
    assert client.get(f"{API}/auth/session").status_code == 200
    assert client.get(f"{API}/audit").status_code == 200
    # csrf 夹具只发过一次登录（写），之后全是 GET。
    assert state_of(app).store.count_audit() == before


# ---- 查询端点：过滤、倒序、边界 ----


def test_audit_filters_and_order(client: TestClient, app: FastAPI, csrf: str) -> None:
    state = state_of(app)
    append_event(state, ts_ms=1_000, action="rules.create")
    append_event(state, ts_ms=2_000, action="config.apply", status=503, result="error")
    append_event(state, ts_ms=3_000, action="rules.create")

    newest_first = events_of(client, action="rules.create")
    assert [item["ts_ms"] for item in newest_first] == [3_000, 1_000]
    assert newest_first[0]["action"] == "rules.create"

    since_filtered = events_of(client, action="rules.create", since_ms=2_000)
    assert [item["ts_ms"] for item in since_filtered] == [3_000]

    by_result = events_of(client, result="error")
    assert [(item["ts_ms"], item["status"]) for item in by_result] == [(2_000, 503)]

    combined = events_of(client, action="config.apply", result="error", since_ms=0)
    assert len(combined) == 1


def test_audit_limit_bounds(client: TestClient, app: FastAPI, csrf: str) -> None:
    state = state_of(app)
    for ts_ms in (1_000, 2_000, 3_000):
        append_event(state, ts_ms=ts_ms, action="rules.create")

    limited = events_of(client, action="rules.create", limit=2)
    assert [item["ts_ms"] for item in limited] == [3_000, 2_000]

    # 500 是合法上限（1..500）；越界统一 400 invalid_limit。
    assert client.get(f"{API}/audit", params={"limit": 500}).status_code == 200
    for bad in (0, 501):
        response = client.get(f"{API}/audit", params={"limit": bad})
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_limit"


@pytest.mark.parametrize(
    ("params", "code"),
    [
        ({"since_ms": -1}, "invalid_since"),
        # 超 2^63-1 会让 SQLite 绑定抛 OverflowError（真 500），必须在路由层挡住。
        ({"since_ms": 2**63}, "invalid_since"),
        ({"action": "x" * 65}, "invalid_argument"),
        ({"action": "   "}, "invalid_argument"),
        ({"result": "maybe"}, "invalid_argument"),
        # 游标必须成对出现，且各自的取值范围也要校验。
        ({"before_ts_ms": 1_000}, "invalid_argument"),
        ({"before_id": 1}, "invalid_argument"),
        ({"before_ts_ms": 2**63, "before_id": 1}, "invalid_argument"),
        ({"before_ts_ms": -1, "before_id": 1}, "invalid_argument"),
        ({"before_ts_ms": 1_000, "before_id": 0}, "invalid_argument"),
    ],
)
def test_audit_rejects_bad_filters(
    client: TestClient,
    csrf: str,
    params: dict[str, str | int],
    code: str,
) -> None:
    response = client.get(f"{API}/audit", params=params)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == code
    assert set(response.json()["error"]) <= {"code", "message", "detail"}


def test_audit_requires_session(client: TestClient) -> None:
    response = client.get(f"{API}/audit")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_audit_response_has_no_extra_fields(
    client: TestClient, app: FastAPI, csrf: str
) -> None:
    append_event(state_of(app), ts_ms=1_000, action="rules.create")
    [event] = events_of(client, action="rules.create")
    assert set(event) == AUDIT_FIELDS
    # 顶层形状：events 不变，翻页字段是追加的，没有别的键。
    payload = client.get(f"{API}/audit", params={"action": "rules.create"}).json()
    assert set(payload) == {"count", "events", "has_more", "next_cursor"}


# ---- 翻页：(ts_ms, id) 逆向游标 ----


def test_audit_cursor_pagination(client: TestClient, app: FastAPI, csrf: str) -> None:
    state = state_of(app)
    for index in range(5):
        append_event(
            state,
            ts_ms=1_000 + index,
            path=f"/api/ui/v1/rules/{index}",
            action="rules.create",
        )

    def page(**params: str | int) -> dict[str, Any]:
        response = client.get(f"{API}/audit", params={"action": "rules.create", **params})
        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["count"] == len(payload["events"])
        return payload

    first = page(limit=2)
    assert [item["ts_ms"] for item in first["events"]] == [1_004, 1_003]
    assert first["has_more"] is True
    assert first["next_cursor"] == {
        "ts_ms": first["events"][-1]["ts_ms"],
        "id": first["events"][-1]["id"],
    }

    cursor = first["next_cursor"]
    second = page(limit=2, before_ts_ms=cursor["ts_ms"], before_id=cursor["id"])
    assert [item["ts_ms"] for item in second["events"]] == [1_002, 1_001]
    assert second["has_more"] is True
    assert second["next_cursor"] is not None

    cursor = second["next_cursor"]
    last = page(limit=2, before_ts_ms=cursor["ts_ms"], before_id=cursor["id"])
    assert [item["ts_ms"] for item in last["events"]] == [1_000]
    assert last["has_more"] is False
    assert last["next_cursor"] is None

    # 一页装得下时同样不谎报 has_more。
    everything = page(limit=5)
    assert len(everything["events"]) == 5
    assert everything["has_more"] is False
    assert everything["next_cursor"] is None


def test_audit_cursor_breaks_ties_on_id(client: TestClient, app: FastAPI, csrf: str) -> None:
    state = state_of(app)
    for suffix in ("a", "b", "c"):
        append_event(state, ts_ms=5_000, path=f"/api/ui/v1/rules/{suffix}")

    first = client.get(
        f"{API}/audit", params={"limit": 2, "action": "rules.create"}
    ).json()
    # 同毫秒：id 倒序（后写入的先出），游标同毫秒内继续按 id 向前。
    assert [item["path"] for item in first["events"]] == [
        f"{API}/rules/c",
        f"{API}/rules/b",
    ]
    assert first["next_cursor"] == {
        "ts_ms": 5_000,
        "id": first["events"][-1]["id"],
    }

    second = client.get(
        f"{API}/audit",
        params={
            "limit": 2,
            "action": "rules.create",
            "before_ts_ms": first["next_cursor"]["ts_ms"],
            "before_id": first["next_cursor"]["id"],
        },
    ).json()
    assert [item["path"] for item in second["events"]] == [f"{API}/rules/a"]
    assert second["has_more"] is False
    assert second["next_cursor"] is None


# ---- 中间件：未处理异常、门拒绝、path 不含 query ----


def test_unhandled_exception_is_audited_as_500(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom() -> None:
        raise RuntimeError("boom")

    # /boom 本身不是生产路径，只在测试里登记成一个可审计动作。
    monkeypatch.setitem(app_module.AUDIT_ACTIONS, ("POST", f"{API}/boom"), "qa.boom")
    app.add_api_route(f"{API}/boom", boom, methods=["POST"])

    # raise_server_exceptions=False：断言客户端真的收到统一 500 封套，而不是异常。
    with TestClient(app, raise_server_exceptions=False) as raw_client:
        response = raw_client.post(f"{API}/boom", json={"a": 1})
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"

    [row] = state_of(app).store.list_audit(limit=10, action="qa.boom")
    assert row.status == 500
    assert row.result == "error"
    assert row.path == f"{API}/boom"
    assert row.method == "POST"


def test_gate_rejections_on_registered_paths_are_audited(
    client: TestClient, app: FastAPI, csrf: str
) -> None:
    # 已登记路径被 Host/Origin/JSON 门拒的请求仍是安全事件，必须留痕。
    before = state_of(app).store.count_audit()

    host = client.post(
        f"{API}/rules", json=RULE_BODY, headers={"host": "evil.example"}
    )
    assert host.status_code == 400
    assert host.json()["error"]["code"] == "host_not_allowed"

    origin = client.post(
        f"{API}/rules", json=RULE_BODY, headers={"origin": "http://evil.example"}
    )
    assert origin.status_code == 403
    assert origin.json()["error"]["code"] == "origin_not_allowed"

    media = client.post(
        f"{API}/rules",
        content=b"src_ip=any",
        headers={"content-type": "text/plain", CSRF_HEADER: csrf},
    )
    assert media.status_code == 415
    assert media.json()["error"]["code"] == "unsupported_media_type"

    rows = state_of(app).store.list_audit(limit=10, action="rules.create")
    assert [(row.status, row.result) for row in rows] == [
        (415, "failed"),
        (403, "denied"),
        (400, "failed"),
    ]
    assert all(row.path == f"{API}/rules" for row in rows)
    assert state_of(app).store.count_audit() == before + 3


def test_audit_path_excludes_query(client: TestClient, app: FastAPI, csrf: str) -> None:
    # 真实带 query 的写请求（不是构造 audit_action 的纯函数调用）：过滤条件可能带
    # 敏感来源信息，不能进 path。请求体缺 proto，probe 回 400，不会真建规则。
    response = client.post(
        f"{API}/rules?src_ip=203.0.113.9",
        json={"src_ip": "203.0.113.9"},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_argument"

    [row] = state_of(app).store.list_audit(limit=10, action="rules.create")
    assert row.path == f"{API}/rules"
    assert "?" not in row.path
    assert "203.0.113.9" not in json.dumps(dataclasses.asdict(row), ensure_ascii=False)


# ---- 不泄密 ----


def test_audit_never_stores_request_body_or_secrets(
    client: TestClient, app: FastAPI, csrf: str
) -> None:
    login = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert login.status_code == 200
    fresh_csrf = login.json()["csrf_token"]
    created = client.post(
        f"{API}/rules",
        json={**RULE_BODY, "src_ip": "203.0.113.77"},
        headers={CSRF_HEADER: fresh_csrf},
    )
    assert created.status_code == 201

    events = events_of(client, limit=500)
    assert {"auth.login", "rules.create"} <= {item["action"] for item in events}

    blob = json.dumps(events, ensure_ascii=False)
    for secret in (ADMIN_PASSWORD, fresh_csrf, csrf, "203.0.113.77"):
        assert secret not in blob
    # 也不落库（审计行的每一列都不含正文/凭据）。
    rows = state_of(app).store.list_audit(limit=500)
    stored = json.dumps(
        [dataclasses.asdict(row) for row in rows], default=str, ensure_ascii=False
    )
    for secret in (ADMIN_PASSWORD, fresh_csrf, csrf, "203.0.113.77"):
        assert secret not in stored
    # path 只到路由为止：带 query 的写请求不把过滤条件写进审计。
    assert all("?" not in row.path for row in rows)


# ---- 审计写失败不影响原请求 ----


def test_audit_write_failure_does_not_change_response(
    client: TestClient, app: FastAPI, csrf: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = state_of(app)

    def explode(**kwargs: object) -> int:
        raise sqlite3.Error("audit table is locked")

    before = state.store.count_audit()
    monkeypatch.setattr(state.store, "append_audit", explode)

    # 成功路径：状态码与响应体保持原样（200 + 会话载荷）。
    ok = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert ok.status_code == 200
    assert ok.json()["authenticated"] is True
    # 登录换了会话：之后的写请求要用新会话的 CSRF token。
    fresh_csrf = ok.json()["csrf_token"]

    # 拒绝路径：403 csrf_invalid 不被审计故障吞掉/改写。
    denied = client.post(f"{API}/rules", json=RULE_BODY)
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "csrf_invalid"

    # 业务错误路径同样原样返回。
    missing = client.delete(f"{API}/rules/999", headers={CSRF_HEADER: fresh_csrf})
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"
    # 一条都没写进去，也不影响上面三个响应的状态码。
    assert state.store.count_audit() == before


# ---- 保留期 ----


def test_purge_audit_enforces_retention(client: TestClient, app: FastAPI) -> None:
    state = state_of(app)
    now_ms = int(time.time() * 1000)
    append_event(state, ts_ms=now_ms - (AUDIT_RETENTION_S + 3600) * 1000)
    append_event(state, ts_ms=now_ms)
    assert state.store.count_audit() == 2

    run_maintenance(state)

    rows = state.store.list_audit(limit=100)
    assert [row.ts_ms for row in rows] == [now_ms]


def test_purge_audit_store_method(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "audit.db"))
    store.initialize()
    for ts_ms in (1_000, 2_000, 3_000):
        store.append_audit(
            ts_ms=ts_ms,
            actor="admin",
            method="POST",
            path="/api/ui/v1/rules",
            status=200,
            client_ip="127.0.0.1",
            result="ok",
            action="rules.create",
        )

    assert store.purge_audit(2_000) == 1
    assert [row.ts_ms for row in store.list_audit(limit=100)] == [3_000, 2_000]


# ---- 映射表（纯函数，逐项锁死） ----


@pytest.mark.parametrize(
    ("method", "path", "action"),
    [
        ("POST", "/api/ui/v1/auth/login", "auth.login"),
        ("POST", "/api/ui/v1/auth/bootstrap", "auth.bootstrap"),
        ("POST", "/api/ui/v1/auth/logout", "auth.logout"),
        ("POST", "/api/ui/v1/rules", "rules.create"),
        ("POST", "/api/ui/v1/rules/import", "rules.import"),
        ("POST", "/api/ui/v1/rules/delete", "rules.delete"),
        ("PUT", "/api/ui/v1/rules/7", "rules.update"),
        ("DELETE", "/api/ui/v1/rules/7", "rules.delete"),
        ("PUT", "/api/ui/v1/config/draft", "config.draft"),
        ("POST", "/api/ui/v1/config/validate", "config.validate"),
        ("POST", "/api/ui/v1/config/apply", "config.apply"),
        (
            "POST",
            f"/api/ui/v1/config/revisions/{'a' * 64}/rollback",
            "config.rollback",
        ),
        ("POST", "/api/ui/v1/system/restart", "system.restart"),
        ("POST", "/api/ui/v1/settings/password", "settings.password"),
        ("POST", "/api/ui/v1/engines/zeek/check", "engines.check"),
        # 未命中路径不猜也不落库：返回 None（不再有 http.<method> 兜底）。
        ("POST", "/api/ui/v1/unknown", None),
        ("PATCH", "/api/ui/v1/overview", None),
        ("DELETE", "/api/ui/v1/settings", None),
        # 动态族只认「恰好一段」：多一段、少 /rollback、方法不对都不算已登记。
        ("POST", "/api/ui/v1/rules/7/extra", None),
        ("PUT", "/api/ui/v1/rules/7/extra", None),
        ("DELETE", "/api/ui/v1/rules/7/extra", None),
        ("PUT", "/api/ui/v1/rules/7/", None),
        ("PUT", "/api/ui/v1/rules", None),
        ("DELETE", "/api/ui/v1/rules", None),
        ("POST", "/api/ui/v1/rules/7", None),
        # QA P2：参数形状与真实路由不一致的路径不落库：rule id 必须数字、
        # revision 必须 64 位**小写** hex（路由会回 400/404，没有可审计的对象）。
        ("PUT", "/api/ui/v1/rules/foo", None),
        ("DELETE", "/api/ui/v1/rules/foo", None),
        ("PUT", "/api/ui/v1/rules/7abc", None),
        ("PUT", "/api/ui/v1/rules/-1", None),
        ("PUT", "/api/ui/v1/rules/1.5", None),
        ("POST", "/api/ui/v1/config/revisions/foo/rollback", None),
        ("POST", "/api/ui/v1/config/revisions/abc/rollback", None),
        ("POST", f"/api/ui/v1/config/revisions/{'a' * 63}/rollback", None),
        ("POST", f"/api/ui/v1/config/revisions/{'a' * 65}/rollback", None),
        ("POST", f"/api/ui/v1/config/revisions/{'A' * 64}/rollback", None),
        ("POST", f"/api/ui/v1/config/revisions/{'g' * 64}/rollback", None),
        ("POST", "/api/ui/v1/config/revisions/x", None),
        ("POST", "/api/ui/v1/config/revisions/x/rollback/extra", None),
        ("PUT", "/api/ui/v1/config/revisions/x/rollback", None),
        ("DELETE", "/api/ui/v1/config/revisions/x/rollback", None),
        ("POST", "/api/ui/v1/config/revisions/", None),
    ],
)
def test_audit_action_mapping(method: str, path: str, action: str | None) -> None:
    assert audit_action(method, path) == action


def test_audit_result_mapping() -> None:
    assert audit_result(200) == "ok"
    assert audit_result(201) == "ok"
    assert audit_result(304) == "ok"
    assert audit_result(401) == "denied"
    assert audit_result(403) == "denied"
    assert audit_result(404) == "failed"
    assert audit_result(429) == "failed"
    assert audit_result(500) == "error"
    assert audit_result(503) == "error"
