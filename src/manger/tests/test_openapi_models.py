"""OpenAPI 结构门禁：关键端点必须是「具名模型」，不能退回自由 dict。

背景（W14 / AC-90）：路由没有 ``response_model`` 时，OpenAPI 里 2xx 的 schema 是
``{}`` 或纯 ``additionalProperties``，``ui`` 生成出来的 ``schema.d.ts`` 只能是
``Record<string, unknown>``，字段改名/删字段都没有门禁会打红。这里直接解析
``app.openapi()``，对 QA 点名的端点断言：

1. 2xx 的 JSON schema 是 ``$ref``，指向 ``components.schemas`` 里的具名模型；
2. 该模型有非空的 ``properties``（不是 ``{}``、也不是纯 ``additionalProperties``）；
3. 端点响应里实际存在的字段都在 ``properties`` 里（漏字段 = 模型漏字段）；
4. 需要收窄的嵌套对象（``overview.bff/probe/system/sampler``、
   ``config/revisions[].…``）同样是具名模型，而不是整段自由 dict。

注意：本文件只读 OpenAPI 文档，不发请求；响应体的逐字段一致性由
``test_auth.py``/``test_overview.py``/``test_config_routes.py`` 的既有断言兜底
（FastAPI 会按模型过滤字段）。
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI

API = "/api/ui/v1"
COMPONENTS_PREFIX = "#/components/schemas/"

# 端点 → 2xx schema 必须具备的顶层属性（缺一个就说明模型比响应窄）。
KEY_ENDPOINTS: dict[tuple[str, str], frozenset[str]] = {
    ("post", f"{API}/auth/login"): frozenset(
        {"authenticated", "username", "csrf_token", "expires_at", "phase"}
    ),
    ("post", f"{API}/auth/bootstrap"): frozenset(
        {"authenticated", "username", "csrf_token", "expires_at", "phase"}
    ),
    ("post", f"{API}/auth/logout"): frozenset(
        {"authenticated", "username", "csrf_token", "expires_at", "phase"}
    ),
    ("get", f"{API}/auth/session"): frozenset(
        {"authenticated", "username", "csrf_token", "expires_at", "phase"}
    ),
    ("get", f"{API}/overview"): frozenset(
        {"generated_at_ms", "cached", "bff", "probe", "system", "sampler"}
    ),
    ("get", f"{API}/config/draft"): frozenset(
        {"revision", "sha256", "size", "created_at", "content"}
    ),
    ("put", f"{API}/config/draft"): frozenset(
        {"revision", "sha256", "size", "created_at", "content"}
    ),
    ("post", f"{API}/config/validate"): frozenset(
        {"revision", "valid", "exit_code", "stderr_tail"}
    ),
    ("post", f"{API}/config/apply"): frozenset(
        {"path", "revision", "previous_revision", "backup", "restarted", "draft_revision"}
    ),
    ("get", f"{API}/config/revisions"): frozenset({"revisions", "active"}),
    ("post", f"{API}/config/revisions/{{revision}}/rollback"): frozenset(
        {
            "path",
            "revision",
            "previous_revision",
            "backup",
            "restarted",
            "rolled_back_from",
        }
    ),
}


def _operation(document: dict[str, Any], method: str, path: str) -> dict[str, Any]:
    operation = document["paths"][path][method]
    assert isinstance(operation, dict)
    return operation


def _json_schema(document: dict[str, Any], method: str, path: str) -> dict[str, Any]:
    """取 2xx 的 application/json schema；200 与 201 都认（本 BFF 全是 200）。"""

    responses = _operation(document, method, path)["responses"]
    successes = [status for status in responses if status.startswith("2")]
    assert successes, f"{method.upper()} {path} has no 2xx response"
    for status in successes:
        media = responses[status].get("content") or {}
        if "application/json" in media:
            schema = media["application/json"].get("schema")
            assert isinstance(schema, dict), f"{method.upper()} {path} 2xx has no JSON schema"
            return schema
    raise AssertionError(f"{method.upper()} {path} 2xx is not application/json")


def _resolve(document: dict[str, Any], schema: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """把 ``$ref`` 解析成 (模型名, 模型 schema)；不是具名模型就断言失败。

    FastAPI 在少数版本里会把响应 schema 包成 ``allOf: [{$ref}]``（带 description
    时），两种情况都算「通过 $ref 指向 components.schemas」。
    """

    ref = schema.get("$ref")
    if ref is None:
        members = schema.get("allOf")
        if isinstance(members, list) and len(members) == 1:
            ref = members[0].get("$ref")
    assert isinstance(ref, str), f"expected a $ref to a named model, got {schema!r}"
    assert ref.startswith(COMPONENTS_PREFIX), ref
    name = ref[len(COMPONENTS_PREFIX) :]
    return name, document["components"]["schemas"][name]


def _is_nullable(property_schema: dict[str, Any]) -> bool:
    """``str | None`` 在 OpenAPI 里是 anyOf(…, null)（或 type 数组里带 null）。"""

    members = property_schema.get("anyOf")
    if isinstance(members, list) and any(member.get("type") == "null" for member in members):
        return True
    declared = property_schema.get("type")
    if isinstance(declared, list) and "null" in declared:
        return True
    return property_schema.get("nullable") is True


def _non_null_branch(property_schema: dict[str, Any]) -> dict[str, Any]:
    """从 ``X | None`` 的 anyOf 里取 X 那个分支。"""

    members = property_schema.get("anyOf")
    assert isinstance(members, list), f"expected anyOf for an optional model, got {property_schema}"
    for member in members:
        if member.get("type") != "null":
            return member
    raise AssertionError(f"no non-null branch in {property_schema}")


def _properties(document: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    """取模型的 properties，并断言它不是空对象/纯 additionalProperties。"""

    name, model = _resolve(document, schema)
    properties = model.get("properties")
    assert isinstance(properties, dict) and properties, (
        f"model {name} has no properties (free-form dict would regress schema.d.ts)"
    )
    return properties


def test_key_endpoints_use_named_response_models(app: FastAPI) -> None:
    document = app.openapi()
    for (method, path), expected in KEY_ENDPOINTS.items():
        schema = _json_schema(document, method, path)
        name, model = _resolve(document, schema)
        properties = model.get("properties")
        assert isinstance(properties, dict) and properties, f"{method.upper()} {path} -> {name}"
        missing = expected - set(properties)
        assert not missing, f"{name} leaks fields of {method.upper()} {path}: {sorted(missing)}"
        # 顶层键必须是显式属性；整段 additionalProperties 的模型会被 UI 退化成 Record。
        assert "additionalProperties" not in model, f"{name} is a free-form object"


def test_session_model_fields_are_nullable_not_missing(app: FastAPI) -> None:
    """logout/匿名态没有 csrf_token 与 phase：字段要在，可为 null。"""

    document = app.openapi()
    name, model = _resolve(document, _json_schema(document, "post", f"{API}/auth/logout"))
    assert name == "SessionResponse"
    properties = model["properties"]
    for field in ("username", "csrf_token", "expires_at", "phase"):
        assert field in properties
        assert _is_nullable(properties[field]), (
            f"{field} must be nullable, got {properties[field]}"
        )
    assert properties["authenticated"]["type"] == "boolean"


def test_overview_nested_objects_are_modelled(app: FastAPI) -> None:
    """overview 的一层嵌套必须是具名模型，不能只把顶层键列出来。"""

    document = app.openapi()
    top = _properties(document, _json_schema(document, "get", f"{API}/overview"))

    expected_nested: dict[str, frozenset[str]] = {
        "bff": frozenset({"version", "phase", "contract", "uptime_s"}),
        "probe": frozenset(
            {"available", "base_url", "unit", "health", "engines", "stats", "error"}
        ),
        "system": frozenset({"unit", "process", "degraded"}),
        "sampler": frozenset(
            {
                "interval_s",
                "retention_s",
                "samples",
                "errors",
                "last_ts_ms",
                "persist_retention_s",
                "persist_errors",
            }
        ),
    }
    for field, fields in expected_nested.items():
        nested = _properties(document, top[field])
        missing = fields - set(nested)
        assert not missing, f"overview.{field} is missing {sorted(missing)}"

    # system.unit / system.process 是「可空但具名」的模型（探针/unit 不在时 null）。
    system = _properties(document, top["system"])
    for field in ("unit", "process"):
        _, nested = _resolve(document, _non_null_branch(system[field]))
        assert nested["properties"], f"overview.system.{field} must keep its fields"


def test_config_models_cover_nested_fields(app: FastAPI) -> None:
    """revisions[] 与 rollback 的字段逐一对齐 helper 契约。"""

    document = app.openapi()
    top = _properties(document, _json_schema(document, "get", f"{API}/config/revisions"))
    items = top["revisions"]["items"]
    nested = _properties(document, items)
    assert {"revision", "size", "created_at"} <= set(nested)
    assert top["active"]["type"] == "string"

    rollback = _properties(
        document, _json_schema(document, "post", f"{API}/config/revisions/{{revision}}/rollback")
    )
    assert rollback["rolled_back_from"]["type"] == "string"
    assert rollback["restarted"]["type"] == "boolean"


def test_models_declared_in_components(app: FastAPI) -> None:
    """被点名的模型都进 components.schemas，且名字稳定（UI 生成类型依赖它）。"""

    document = app.openapi()
    schemas = {name for name in document["components"]["schemas"]}
    expected = {
        "SessionResponse",
        "OverviewResponse",
        "BffInfo",
        "ProbeOverview",
        "SystemOverview",
        "SystemUnit",
        "SystemProcess",
        "SamplerOverview",
        "DraftResponse",
        "ValidateResponse",
        "ApplyResponse",
        "RevisionEntry",
        "RevisionsResponse",
        "RollbackResponse",
    }
    missing = expected - schemas
    assert not missing, f"models missing from components.schemas: {sorted(missing)}"
