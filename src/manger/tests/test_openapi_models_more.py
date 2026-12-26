"""OpenAPI 结构门禁（W17 / AC-92）：BFF 自有响应全部具名，probe 透传保持自由 dict。

W14 只给 QA 点名的关键端点建模（``test_openapi_models.py``）；这里补上其余**BFF 自己
生成**的响应，并锁住探针透传端点，防止两件事同时发生：

1. 自建响应退回自由 dict —— ``ui`` 生成的 ``schema.d.ts`` 又会变成
   ``Record<string, unknown>``，字段改名没有门禁；
2. 有人顺手给 ``GET /stats``、``GET /engines``、``GET /config`` 也建模 —— 那等于在 BFF
   复制一份 probe 的 HTTP 契约，probe 演进时两边会互相打架。

本文件只读 ``app.openapi()``，不发请求：响应体的逐字段一致性由既有响应测试兜底
（FastAPI 按模型过滤字段，漏字段会打到 ``test_rules.py``/``test_logs.py``/
``test_overview.py``/``test_system.py``/``test_settings_api.py``）。

解析 ``$ref``/``anyOf`` 的小工具与 W14 共用一份（``tests/test_openapi_models.py``），
避免两个门禁对「什么叫具名模型」给出不同口径。
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI

from tests.test_openapi_models import (
    API,
    _is_nullable,
    _json_schema,
    _non_null_branch,
    _properties,
    _resolve,
)

# 端点 → (2xx 的具名模型, 该模型必须声明的顶层字段)。模型名是 ``ui`` 生成类型的
# 键，改名等同于破坏契约，所以在这里逐条锁死。
OWN_ENDPOINTS: dict[tuple[str, str], tuple[str, frozenset[str]]] = {
    ("get", f"{API}/rules"): ("RulesResponse", frozenset({"rules", "count"})),
    ("post", f"{API}/rules"): ("RuleResponse", frozenset({"rule"})),
    ("get", f"{API}/rules/export"): (
        "ExportDocument",
        frozenset({"schema", "exported_at", "count", "rules"}),
    ),
    ("post", f"{API}/rules/import"): (
        "ImportResult",
        frozenset({"dry_run", "created", "failed", "results"}),
    ),
    ("post", f"{API}/rules/delete"): ("DeleteResult", frozenset({"deleted"})),
    ("get", f"{API}/rules/{{rule_id}}"): ("RuleResponse", frozenset({"rule"})),
    ("put", f"{API}/rules/{{rule_id}}"): ("RuleResponse", frozenset({"rule"})),
    ("delete", f"{API}/rules/{{rule_id}}"): ("DeleteResult", frozenset({"deleted"})),
    ("get", f"{API}/logs"): (
        "LogsResponse",
        frozenset({"unit", "source", "q", "count", "entries"}),
    ),
    ("get", f"{API}/stats/history"): (
        "HistoryResponse",
        frozenset(
            {"window_s", "requested", "retention_s", "interval_s", "source", "count", "samples"}
        ),
    ),
    ("get", f"{API}/system"): (
        "SystemState",
        frozenset({"generated_at_ms", "bff", "unit", "process", "degraded", "probe"}),
    ),
    ("get", f"{API}/settings"): (
        "SettingsResponse",
        frozenset(
            {
                "generated_at_ms",
                "bff",
                "probe",
                "security",
                "sampler",
                "logs",
                "capabilities",
            }
        ),
    ),
    # QA P2：改口令以前没挂 response_model（OpenAPI 是自由 dict），现在与登录同构。
    ("post", f"{API}/settings/password"): (
        "ChangePasswordResponse",
        frozenset(
            {
                "authenticated",
                "username",
                "csrf_token",
                "expires_at",
                "phase",
                "sessions_revoked",
            }
        ),
    ),
    ("post", f"{API}/system/restart"): (
        "RestartResponse",
        frozenset({"unit", "exit_code", "stderr_tail"}),
    ),
    ("get", f"{API}/healthz"): (
        "HealthzResponse",
        frozenset({"status", "service", "version", "phase", "contract"}),
    ),
    ("get", f"{API}/version"): (
        "VersionResponse",
        frozenset({"bff", "probe", "helper", "connector"}),
    ),
}

# 探针透传端点：契约由 probe 定义，BFF 只转发。
PASSTHROUGH_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("get", f"{API}/stats"),
    ("get", f"{API}/engines"),
    ("get", f"{API}/config"),
)

# sampler.StatsSample.to_dict() 的逐字段镜像；字段随采样口径演进时必须两边一起改。
STATS_SAMPLE_FIELDS = frozenset(
    {
        "ts_ms",
        "uptime_ms",
        "captured_packets",
        "captured_bytes",
        "matched_packets",
        "filtered_out_packets",
        "accepted_packets",
        "queue_drops",
        "all_down_drops",
        "captured_pps_1s",
        "engine",
        "engine_state",
        "engine_sent_packets",
        "engine_send_errors",
        "engine_mtu_errors",
    }
)


def test_own_endpoints_use_named_response_models(app: FastAPI) -> None:
    document = app.openapi()
    for (method, path), (expected_name, expected_fields) in OWN_ENDPOINTS.items():
        schema = _json_schema(document, method, path)
        name, model = _resolve(document, schema)
        assert name == expected_name, f"{method.upper()} {path} -> {name}"
        properties = model.get("properties")
        assert isinstance(properties, dict) and properties, f"{name} has no properties"
        missing = expected_fields - set(properties)
        assert not missing, f"{name} is missing {sorted(missing)}"
        # 顶层键必须是显式属性；整段 additionalProperties 的模型会让 UI 退回 Record。
        assert "additionalProperties" not in model, f"{name} is a free-form object"


def test_created_rule_documents_201_and_keeps_the_envelope(app: FastAPI) -> None:
    """``POST /rules`` 是 201 且封套是 ``{"rule": …}``：不能把 Rule 直接当响应模型。"""

    document = app.openapi()
    responses = document["paths"][f"{API}/rules"]["post"]["responses"]
    successes = sorted(status for status in responses if status.startswith("2"))
    assert successes == ["201"], successes
    name, model = _resolve(document, _json_schema(document, "post", f"{API}/rules"))
    assert name == "RuleResponse"
    rule_name, rule = _resolve(document, model["properties"]["rule"])
    assert rule_name == "Rule"
    # ``dst_port`` 既可能是数字也可能是 "any"，不能收窄成一种。
    assert set(rule["properties"]) >= {"id", "src_ip", "dst_ip", "dst_port", "proto"}


def test_import_result_models_every_item(app: FastAPI) -> None:
    """试运行与真导入共用 ImportResult：逐条结果与错误都必须是具名模型。"""

    document = app.openapi()
    top = _properties(document, _json_schema(document, "post", f"{API}/rules/import"))
    # 试运行只有 count，真导入只有 created/failed：两种形态都必须在 properties 里。
    assert {"dry_run", "count", "created", "failed", "results"} <= set(top)

    item_name, item = _resolve(document, top["results"]["items"])
    assert item_name == "ImportItemResult"
    assert {"index", "ok", "rule", "error"} <= set(item["properties"])

    error_name, error = _resolve(document, _non_null_branch(item["properties"]["error"]))
    assert error_name == "ImportItemError"
    assert {"code", "message"} <= set(error["properties"])

    rule_name, _ = _resolve(document, _non_null_branch(item["properties"]["rule"]))
    assert rule_name == "Rule"


def test_nested_responses_are_modelled(app: FastAPI) -> None:
    """一层嵌套同样是具名模型：不能只把顶层键列出来。"""

    document = app.openapi()

    settings = _properties(document, _json_schema(document, "get", f"{API}/settings"))
    expected_sections = {
        "bff": ("SettingsBff", {"version", "phase", "contract", "uptime_s", "host", "port"}),
        "probe": ("SettingsProbe", {"base_url", "unit", "api_scope", "probe_auth"}),
        "security": ("SettingsSecurity", {"admin_username", "session_ttl_s", "active_sessions"}),
        "sampler": ("SettingsSampler", {"enabled", "interval_s", "retention_s"}),
        "logs": ("SettingsLogs", {"source", "unit", "limit_max", "stream_max"}),
    }
    for field, (expected_name, fields) in expected_sections.items():
        name, model = _resolve(document, settings[field])
        assert name == expected_name, f"settings.{field} -> {name}"
        assert fields <= set(model["properties"]), f"{name} is missing {sorted(fields)}"

    capability_name, capability = _resolve(document, settings["capabilities"]["items"])
    assert capability_name == "Capability"
    assert {"id", "available", "path", "requires"} <= set(capability["properties"])


def test_system_and_logs_nested_models(app: FastAPI) -> None:
    document = app.openapi()

    system = _properties(document, _json_schema(document, "get", f"{API}/system"))
    bff_name, bff = _resolve(document, system["bff"])
    assert bff_name == "SystemBffInfo"
    assert {"version", "phase", "probe_url", "uptime_s"} <= set(bff["properties"])
    probe_name, probe = _resolve(document, system["probe"])
    assert probe_name == "SystemProbeInfo"
    assert {"available", "version", "contract", "uptime_ms", "error"} <= set(probe["properties"])
    # unit/process 可为 null（unit 不在、/proc 读不到），但 null 时字段仍要具名。
    for field, expected_name in (("unit", "SystemUnit"), ("process", "SystemProcess")):
        name, model = _resolve(document, _non_null_branch(system[field]))
        assert name == expected_name, f"system.{field} -> {name}"
        assert model["properties"], f"{name} must keep its fields"

    logs = _properties(document, _json_schema(document, "get", f"{API}/logs"))
    entry_name, entry = _resolve(document, logs["entries"]["items"])
    assert entry_name == "LogEntry"
    assert {"ts", "level", "unit", "message"} <= set(entry["properties"])
    # 没给 q 时是 null 而不是缺字段。
    assert _is_nullable(logs["q"])


def test_history_samples_mirror_the_sampler(app: FastAPI) -> None:
    """``samples[]`` 的字段集合必须与 ``sampler.StatsSample.to_dict()`` 完全一致。"""

    document = app.openapi()
    top = _properties(document, _json_schema(document, "get", f"{API}/stats/history"))
    name, sample = _resolve(document, top["samples"]["items"])
    assert name == "StatsSample"
    assert set(sample["properties"]) == STATS_SAMPLE_FIELDS
    assert top["source"]["type"] == "string"
    assert top["count"]["type"] == "integer"


def test_probe_passthrough_endpoints_stay_free_form(app: FastAPI) -> None:
    """``/stats``、``/engines``、``/config`` 是 probe 透传：不得出现具名响应模型。"""

    document = app.openapi()
    for method, path in PASSTHROUGH_ENDPOINTS:
        schema = _json_schema(document, method, path)
        assert "$ref" not in schema, f"{method.upper()} {path} must not point at a named model"
        # FastAPI 从返回注解推出 ``dict[str, Any]``：整段自由对象，没有 properties。
        assert "allOf" not in schema, schema
        assert schema.get("type") == "object", schema
        assert schema.get("additionalProperties") is True, schema
        assert not schema.get("properties"), schema


def test_logs_stream_is_documented_as_sse(app: FastAPI) -> None:
    """SSE 是流：只声明 text/event-stream，不挂 JSON 模型（挂上就是假契约）。"""

    document = app.openapi()
    content = document["paths"][f"{API}/logs/stream"]["get"]["responses"]["200"]["content"]
    assert "text/event-stream" in content
    assert "application/json" not in content


def test_models_declared_in_components(app: FastAPI) -> None:
    """新模型都进 components.schemas，名字稳定（UI 生成类型依赖）。"""

    document = app.openapi()
    schemas = set(document["components"]["schemas"])
    expected = {name for name, _ in OWN_ENDPOINTS.values()} | {
        "Rule",
        "ImportItemResult",
        "ImportItemError",
        "SettingsBff",
        "SettingsProbe",
        "SettingsSecurity",
        "SettingsSampler",
        "SettingsLogs",
        "Capability",
        "StatsSample",
        "LogEntry",
        "SystemBffInfo",
        "SystemProbeInfo",
        "SystemUnit",
        "SystemProcess",
        "VersionBff",
        "VersionProbe",
        "VersionHelper",
        "VersionConnector",
    }
    missing = expected - schemas
    assert not missing, f"models missing from components.schemas: {sorted(missing)}"


def test_own_endpoints_are_all_registered(app: FastAPI) -> None:
    """门禁本身别写错路径：表里每条端点都得真的出现在 OpenAPI 里。"""

    document = app.openapi()
    for method, path in OWN_ENDPOINTS:
        operations: dict[str, Any] = document["paths"].get(path, {})
        assert method in operations, f"{method.upper()} {path} is not in the OpenAPI document"
