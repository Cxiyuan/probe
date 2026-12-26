"""契约门禁：P0 端点集合必须与文档一致（新增/删除端点会打红）。"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

OPENAPI_PATHS = "/api/ui/v1/openapi.json"

# 说明：`/api/ui/v1/openapi.json` 是 OpenAPI 文档端点，本身不出现在 document["paths"]，
# 因此不列入下表；它的可用性与 200 由 test_openapi_is_public 覆盖（对应 F-15）。
EXPECTED_OPERATIONS: frozenset[tuple[str, str]] = frozenset(
    {
        ("get", "/api/ui/v1/healthz"),
        ("post", "/api/ui/v1/auth/login"),
        ("post", "/api/ui/v1/auth/logout"),
        ("post", "/api/ui/v1/auth/bootstrap"),
        ("get", "/api/ui/v1/auth/session"),
        ("get", "/api/ui/v1/overview"),
        ("get", "/api/ui/v1/stats"),
        ("get", "/api/ui/v1/stats/history"),
        ("get", "/api/ui/v1/engines"),
        ("get", "/api/ui/v1/config"),
        ("put", "/api/ui/v1/config/draft"),
        ("get", "/api/ui/v1/config/draft"),
        ("post", "/api/ui/v1/config/validate"),
        ("post", "/api/ui/v1/config/apply"),
        ("get", "/api/ui/v1/config/revisions"),
        ("post", "/api/ui/v1/config/revisions/{revision}/rollback"),
        ("post", "/api/ui/v1/system/restart"),
        ("post", "/api/ui/v1/engines/zeek/check"),
        ("get", "/api/ui/v1/rules"),
        ("post", "/api/ui/v1/rules"),
        ("get", "/api/ui/v1/rules/export"),
        ("post", "/api/ui/v1/rules/import"),
        ("post", "/api/ui/v1/rules/delete"),
        ("get", "/api/ui/v1/rules/{rule_id}"),
        ("put", "/api/ui/v1/rules/{rule_id}"),
        ("delete", "/api/ui/v1/rules/{rule_id}"),
        ("get", "/api/ui/v1/logs"),
        ("get", "/api/ui/v1/logs/stream"),
        ("get", "/api/ui/v1/system"),
        ("get", "/api/ui/v1/settings"),
        ("post", "/api/ui/v1/settings/password"),
        ("get", "/api/ui/v1/audit"),
        ("get", "/api/ui/v1/version"),
    }
)

# AC-36 把操作数写成固定数字（当前 33）：新增/删除端点时必须同批改文档，
# 所以这里也把数字锁住，而不是只比集合（集合相等时数字仍然可能被误写成 31）。
EXPECTED_OPERATION_COUNT = 33

HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})


def test_openapi_is_public(client: TestClient) -> None:
    response = client.get(OPENAPI_PATHS)
    assert response.status_code == 200
    assert response.json()["info"]["version"] == "0.1.0"


def test_get_config_is_registered_once(app: FastAPI) -> None:
    # GET /config 从 overview 移到 routes/config.py；重复注册会让“哪个处理器生效”变得不确定。
    paths = [getattr(route, "path", "") for route in app.routes]
    assert paths.count("/api/ui/v1/config") == 1


def test_openapi_has_p0_endpoints(client: TestClient) -> None:
    document = client.get(OPENAPI_PATHS).json()
    operations = {
        (method, path)
        for path, item in document["paths"].items()
        for method in item
        if method in HTTP_METHODS
    }
    missing = EXPECTED_OPERATIONS - operations
    assert not missing, f"missing endpoints: {sorted(missing)}"
    unexpected = operations - EXPECTED_OPERATIONS
    assert not unexpected, f"endpoints not covered by FEATURES.md: {sorted(unexpected)}"


def test_operation_count_matches_acceptance_doc(client: TestClient) -> None:
    """AC-36 的「33 个操作」按 ``EXPECTED_OPERATIONS`` 实计（文档数字也被门禁）。"""

    document = client.get(OPENAPI_PATHS).json()
    operations = {
        (method, path)
        for path, item in document["paths"].items()
        for method in item
        if method in HTTP_METHODS
    }
    assert len(operations) == len(EXPECTED_OPERATIONS) == EXPECTED_OPERATION_COUNT
