"""规则：透传 probe 的 /api/v1/filters，外加导出/导入。

写操作必须经 probe（它串行化写库并原子替换内存快照），BFF 不碰 filters.db。
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Body, Depends, Request, Response
from pydantic import BaseModel

from manger.errors import ApiError
from manger.routes.deps import get_state, require_csrf
from manger.schemas import (
    DeleteResult,
    ExportDocument,
    ImportResult,
    RuleResponse,
    RulesResponse,
)
from manger.upstream import forward

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["rules"],
    dependencies=[Depends(require_csrf)],
)

RULE_FIELDS = ("src_ip", "dst_ip", "dst_port", "proto")
ALLOWED_QUERY = ("id", "src_ip", "dst_ip", "dst_port", "proto")
EXPORT_SCHEMA = "probe.rules/v1"


class ImportBody(BaseModel):
    rules: list[Any]
    dry_run: bool = False


class DeleteBody(BaseModel):
    ids: list[Any]


def _validate_rule(item: Any, index: int) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ApiError(
            400, "invalid_import", "each rule must be an object", detail={"index": index}
        )
    unknown = sorted(set(item) - set(RULE_FIELDS))
    missing = [field for field in RULE_FIELDS if field not in item]
    if unknown or missing:
        raise ApiError(
            400,
            "invalid_import",
            "rule has unknown or missing fields",
            detail={"index": index, "unknown": unknown, "missing": missing},
        )
    for field in ("src_ip", "dst_ip", "proto"):
        if not isinstance(item[field], str):
            raise ApiError(
                400,
                "invalid_import",
                f"{field} must be a string",
                detail={"index": index, "field": field},
            )
    port = item["dst_port"]
    if isinstance(port, bool) or not isinstance(port, int | str):
        raise ApiError(
            400,
            "invalid_import",
            "dst_port must be an integer or a string",
            detail={"index": index, "field": "dst_port"},
        )
    return dict(item)


@router.get("/rules", response_model=RulesResponse)
async def list_rules(request: Request) -> dict[str, Any]:
    state = get_state(request)
    params: dict[str, str] = {}
    for key in ALLOWED_QUERY:
        value = request.query_params.get(key)
        if value is not None and value != "":
            params[key] = value
    return await forward(state.probe, "GET", "/api/v1/filters", params=params or None)


@router.post("/rules", status_code=201, response_model=RuleResponse)
async def create_rule(request: Request, body: dict[str, Any] = Body(...)) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "POST", "/api/v1/filters", json_body=body)


# 导出端点直接回 ``Response``（自带缩进与 Content-Disposition），FastAPI 对 ``Response``
# 实例不做序列化，所以 ``response_model`` 只负责把 OpenAPI 的 2xx 收窄成具名模型。
@router.get("/rules/export", response_model=ExportDocument)
async def export_rules(request: Request) -> Response:
    state = get_state(request)
    payload = await forward(state.probe, "GET", "/api/v1/filters")
    rules = payload.get("rules", [])
    if not isinstance(rules, list):
        rules = []
    document = {
        "schema": EXPORT_SCHEMA,
        "exported_at": datetime.now(tz=UTC).isoformat(),
        "count": len(rules),
        "rules": rules,
    }
    content = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True)
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="probe-rules.json"'},
    )


@router.post("/rules/import", response_model=ImportResult, response_model_exclude_none=True)
async def import_rules(request: Request, body: ImportBody) -> dict[str, Any]:
    state = get_state(request)
    if not body.rules:
        raise ApiError(400, "invalid_import", "rules must not be empty")
    validated = [_validate_rule(item, index) for index, item in enumerate(body.rules)]
    if body.dry_run:
        return {
            "dry_run": True,
            "count": len(validated),
            "results": [{"index": index, "ok": True} for index in range(len(validated))],
        }

    results: list[dict[str, Any]] = []
    created = 0
    failed = 0
    for index, item in enumerate(validated):
        try:
            response = await forward(state.probe, "POST", "/api/v1/filters", json_body=item)
        except ApiError as exc:
            failed += 1
            results.append(
                {
                    "index": index,
                    "ok": False,
                    "error": {"code": exc.code, "message": exc.message},
                }
            )
            continue
        created += 1
        rule = response.get("rule")
        results.append({"index": index, "ok": True, "rule": rule})
    return {"dry_run": False, "created": created, "failed": failed, "results": results}


@router.post("/rules/delete", response_model=DeleteResult)
async def delete_rules(
    request: Request,
    body: DeleteBody,
) -> dict[str, Any]:
    state = get_state(request)
    if not body.ids:
        raise ApiError(400, "invalid_argument", "ids must not be empty")
    for value in body.ids:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ApiError(400, "invalid_argument", "ids must contain integers only")
    return await forward(
        state.probe,
        "POST",
        "/api/v1/filters/delete",
        json_body={"ids": body.ids},
    )


@router.get("/rules/{rule_id}", response_model=RuleResponse)
async def get_rule(request: Request, rule_id: int) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "GET", f"/api/v1/filters/{rule_id}")


@router.put("/rules/{rule_id}", response_model=RuleResponse)
async def update_rule(
    request: Request,
    rule_id: int,
    body: dict[str, Any] = Body(...),
) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "PUT", f"/api/v1/filters/{rule_id}", json_body=body)


@router.delete("/rules/{rule_id}", response_model=DeleteResult)
async def delete_rule(
    request: Request,
    rule_id: int,
) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "DELETE", f"/api/v1/filters/{rule_id}")
