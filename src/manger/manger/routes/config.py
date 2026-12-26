"""配置管理：草稿、校验、应用、revisions、回滚、外部重启。

所有特权动作都经 root helper（``/run/probe-helper.sock``）执行；BFF 自己只做
「正文规范化 + 草稿存储 + 错误码映射」，不写 ``/xbits/etc``、不调用 systemctl。

正文上限是 48 KiB（按 UTF-8 字节）：helper 的单帧上限是 64 KiB，正文嵌进
JSON 字符串后还要算转义开销，所以 BFF 在 64 KiB 之下留出 16 KiB 余量。

两道「正文大小」闸门不要搞混：

* BFF 的 48 KiB（``MAX_DRAFT_BYTES``）：写草稿/校验之前就拒，同时受 helper 帧上限
  与草稿表存储约束；
* helper 自己的 ``max_content_bytes``：由 helper 的帧上限推导，可能被运维通过
  ``HELPER_MAX_FRAME_BYTES`` 调到**小于 1 MiB**。默认帧上限 64 KiB 时它仍远大于
  48 KiB，所以「BFF 放行的正文」一定能过 helper 的内容闸门；即使运维把 helper 的
  帧上限压到 48 KiB 以下，helper 也只回 ``invalid_content``（BFF → ``400 invalid_draft``），
  既不截断也不落盘，语义仍然安全。
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Mapping
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from manger.errors import ApiError
from manger.helper_client import (
    HelperError,
    HelperProtocolError,
    HelperRequestTooLarge,
    HelperTimeout,
    HelperUnavailable,
)
from manger.routes.deps import AppState, get_state, require_csrf
from manger.schemas import (
    ApplyResponse,
    DraftResponse,
    RestartResponse,
    RevisionsResponse,
    RollbackResponse,
    ValidateResponse,
)
from manger.store import DEFAULT_KEEP_DRAFTS, DraftRow
from manger.upstream import forward

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["config"],
    dependencies=[Depends(require_csrf)],
)

# helper 的帧上限默认 64 KiB；正文 48 KiB 给 JSON 转义与帧头留余量。
# helper 侧的内容闸门（max_content_bytes）由它的帧上限推导、可能小于 1 MiB，但默认
# 帧上限下仍远大于 48 KiB：BFF 通过 = 正文不会被 helper 的内容上限挡住。
MAX_DRAFT_BYTES = 48 * 1024
# revision 只接受 64 位小写 sha256 hex（与 helper 的 is_revision 一致）。
_REVISION_RE = re.compile(r"^[0-9a-f]{64}$")
# probe 的 config/effective 把凭据脱敏成这个占位符；原样回写就等于把一个假 token
# 当成真凭据保存/校验/应用（probe 会拒，更坏的情况是把它当真实值写到磁盘）。
REDACTED_TOKEN = "<redacted>"
REDACTED_TOKEN_MESSAGE = (
    'config.api.token is the redacted placeholder "<redacted>" returned by '
    "GET /config/effective; a redacted token cannot be saved, validated or applied "
    "as-is — re-enter the real token or remove the api.token field"
)
# helper 在「配置已落盘、仅 restart 失败」时返回 502 且 message 以这句开头
# （src/helper/probe_helper/actions.py::_maybe_restart）；BFF 据此标出 applied。
_APPLIED_MESSAGE_PREFIX = "config applied as revision "
# helper 错误码 → (BFF 状态码, BFF code)；未登记的 helper 错误一律 502 helper_error。
# apply_busy 复用 helper_error（409）：既有 code 表里没有 busy，detail.helper_code 保留原码。
# upstream_timeout 是 helper 的**子进程**超时（probe --check-config / systemctl 太慢），
# 语义是「上游慢」而不是「helper 坏了」，必须映射 504；漏登记会落到默认 502，
# 让 UI 把可重试的超时当成 helper 故障。
_HELPER_ERROR_MAP: dict[str, tuple[int, str]] = {
    "unsupported": (501, "helper_unsupported"),
    "invalid_params": (400, "invalid_argument"),
    # helper 拒绝越出白名单的路径（如 revision 目录穿越）：这是调用方参数错，
    # 不是 helper 坏了，不能落到默认 502 helper_error。detail.helper_code 保留原码。
    "path_not_allowed": (400, "invalid_argument"),
    "invalid_content": (400, "invalid_draft"),
    "config_invalid": (422, "config_invalid"),
    "revision_conflict": (409, "revision_conflict"),
    "apply_busy": (409, "helper_error"),
    "upstream_timeout": (504, "helper_timeout"),
}


class DraftBody(BaseModel):
    content: str


class ValidateBody(BaseModel):
    content: str | None = None
    revision: str | None = Field(default=None, max_length=128)


class ApplyBody(BaseModel):
    revision: str = Field(min_length=1, max_length=128)
    expected_revision: str | None = Field(default=None, max_length=128)
    # helper 只认 JSON true/false（1/"true" 算 invalid_params），BFF 也不做宽松转换。
    restart: bool = Field(strict=True)


class RollbackBody(BaseModel):
    restart: bool = Field(strict=True)


def _reject_json_constant(name: str) -> Any:
    """``NaN``/``Infinity``/``-Infinity``：Python 的 json 能读，但**不是合法 JSON**。

    放行的后果：``json.dumps`` 会把它写回成 ``NaN``（非法 JSON），落库后 probe / helper
    的解析器一律报错，而 BFF 自己却认为「保存/校验成功」。所以在解析期就直接拒绝。
    """

    raise ValueError(f"{name} is not valid JSON")


def _reject_redacted_token(parsed: Any) -> None:
    """正文里 ``api.token == "<redacted>"`` 一律拒绝：占位符不是凭据。

    probe 的 ``GET /config/effective`` 把 ``api.token`` 脱敏成 ``"<redacted>"``；
    把这份配置原样回存/校验/应用，等于用占位符覆盖真实 token。这三条路径都要在
    **落库与调 helper 之前** 拒，并给出一条能指引用户重填的消息。
    """

    if not isinstance(parsed, dict):
        return
    api = parsed.get("api")
    if not isinstance(api, dict):
        return
    if api.get("token") == REDACTED_TOKEN:
        raise ApiError(400, "invalid_draft", REDACTED_TOKEN_MESSAGE)


def reject_redacted_token(content: str) -> None:
    """解析正文并拒绝脱敏占位符。

    ``json.JSONDecodeError``（语法错）不动：内容合法性归 probe 判。但 ``ValueError``
    的另外两条路径不是语法错，而是**根本不可能作为配置传给 probe/helper**：

    * ``NaN``/``Infinity``/``-Infinity``（Python 扩展字面常，不是 JSON）；
    * 超长整数（``sys.get_int_max_str_digits`` 上限，默认 4300 位）转换失败。

    两者统一回 ``400 invalid_draft``（QA P2），否则会在 validate/apply 路径变成 500。
    """

    try:
        parsed = json.loads(content, parse_constant=_reject_json_constant)
    except json.JSONDecodeError:
        return
    except ValueError as exc:
        raise ApiError(
            400,
            "invalid_draft",
            f"config content must be valid JSON: {exc}",
        ) from exc
    _reject_redacted_token(parsed)


def _size_error(size: int) -> ApiError:
    return ApiError(
        400,
        "invalid_draft",
        f"config content is {size} bytes; the BFF limit is {MAX_DRAFT_BYTES} bytes "
        f"(UTF-8), because the helper's frame limit is {64 * 1024} bytes and the "
        "body must survive JSON escaping",
    )


def _content_bytes(content: str) -> bytes:
    r"""把正文编成 UTF-8；编不动的（孤立代理项）是请求错误，不是 500。

    ``"\ud800"`` 这类孤立代理项是合法 Python ``str`` 但不是合法 Unicode 文本：
    ``encode("utf-8")`` 会抛 ``UnicodeEncodeError``。草稿还要过 SQLite 与 helper
    的 UTF-8 帧，任何一段都编不动，所以在第一道闸门就直接 ``400 invalid_draft``。
    两种形态都会走到这里：正文里直接带代理项，以及正文里的 ``\ud800`` 转义被
    ``json.loads`` 解成代理项后再 ``json.dumps(ensure_ascii=False)`` 写回原文。
    """

    try:
        return content.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ApiError(
            400,
            "invalid_draft",
            "config content must be valid UTF-8 text: lone surrogate "
            f"U+{ord(content[exc.start]):04X} at index {exc.start} cannot be encoded",
        ) from exc


def check_content_size(content: str) -> int:
    """正文按 UTF-8 字节计必须落在 1..48 KiB；返回字节数。"""

    raw = _content_bytes(content)
    if not raw:
        raise ApiError(400, "invalid_draft", "config content must not be empty")
    if len(raw) > MAX_DRAFT_BYTES:
        raise _size_error(len(raw))
    return len(raw)


def normalize_draft(content: str) -> tuple[str, str, int]:
    """把草稿正文收敛成 ``json.dumps(obj, indent=2)``；返回 (文本, revision, 字节数)。"""

    check_content_size(content)
    try:
        parsed = json.loads(content, parse_constant=_reject_json_constant)
    except json.JSONDecodeError as exc:
        raise ApiError(
            400,
            "invalid_draft",
            f"draft content must be valid JSON: {exc.msg} "
            f"(line {exc.lineno} column {exc.colno})",
        ) from exc
    except ValueError as exc:
        # 超长整数（int 转换上限）与 NaN/Infinity：不是语法错，但同样不能落库。
        raise ApiError(
            400,
            "invalid_draft",
            f"draft content must be valid JSON: {exc}",
        ) from exc
    if not isinstance(parsed, dict):
        raise ApiError(400, "invalid_draft", "draft content must be a JSON object")
    # 脱敏占位符必须在写库前就拒：草稿落库后再 apply 就已经是「假 token」。
    _reject_redacted_token(parsed)

    try:
        # ``allow_nan=False``：``1e400`` 这种溢出成 ``inf`` 的浮点在 json.loads 里
        # 不报错（它没有走 parse_constant），序列化时必须拒，否则会写出非法 JSON。
        normalized = json.dumps(parsed, indent=2, ensure_ascii=False, allow_nan=False)
    except ValueError as exc:
        raise ApiError(
            400,
            "invalid_draft",
            f"draft content must be valid JSON: {exc}",
        ) from exc
    # 原文是 ASCII 的 \ud800 转义时，上面的 json.loads 会解出孤立代理项，
    # ensure_ascii=False 再原样写回；编码这一关必须同样给出 400 而不是 500。
    normalized_bytes = _content_bytes(normalized)
    if len(normalized_bytes) > MAX_DRAFT_BYTES:
        # 美化后的文本会比紧凑输入更大；放行会让后续 validate/apply 必然撞帧上限。
        raise _size_error(len(normalized_bytes))
    revision = hashlib.sha256(normalized_bytes).hexdigest()
    return normalized, revision, len(normalized_bytes)


def _draft_payload(row: DraftRow) -> dict[str, Any]:
    return {
        "revision": row.revision,
        "sha256": row.sha256,
        "size": row.size,
        "created_at": row.created_at,
        "content": row.content,
    }


def _helper_error(exc: HelperError, *, apply_path: bool = False) -> ApiError:
    """helper 错误 → BFF 错误封套。

    ``config_invalid`` 的 stderr 尾部只在 helper 的 message 里，所以原样放进
    ``detail.stderr_tail``；apply/rollback 的 502 若表明「已落盘、仅重启失败」，
    detail 标 ``applied=true``，不能让 UI 以为配置没写进去。
    """

    status, code = _HELPER_ERROR_MAP.get(exc.code, (502, "helper_error"))
    detail: dict[str, Any] = {
        "helper_code": exc.code,
        "helper_message": exc.message,
    }
    if code == "config_invalid":
        # helper 把 probe stderr 尾部拼进了 message，BFF 只在 detail 里再暴露一份。
        detail["stderr_tail"] = exc.message
    applied = (
        apply_path
        and exc.code == "upstream_failed"
        and exc.message.startswith(_APPLIED_MESSAGE_PREFIX)
    )
    if applied:
        detail["applied"] = True
    return ApiError(status, code, exc.message, detail=detail)


async def _call_helper(
    state: AppState,
    action: str,
    params: Mapping[str, Any],
    *,
    apply_path: bool = False,
) -> dict[str, Any]:
    try:
        return await state.helper.call(action, params)
    except HelperUnavailable as exc:
        raise ApiError(
            503,
            "helper_unavailable",
            f"privileged helper is not available: {exc}",
            detail={"socket": state.settings.helper_socket},
        ) from exc
    except HelperTimeout as exc:
        raise ApiError(504, "helper_timeout", str(exc)) from exc
    except HelperRequestTooLarge as exc:
        # 只有正文接近上限时才可能发生（48 KiB 正文 + JSON 转义 > 64 KiB 帧）。
        raise ApiError(
            400,
            "invalid_draft",
            f"config content does not fit the helper frame: {exc}",
        ) from exc
    except HelperProtocolError as exc:
        raise ApiError(502, "helper_error", f"invalid helper response: {exc}") from exc
    except HelperError as exc:
        raise _helper_error(exc, apply_path=apply_path) from exc


@router.get("/config")
async def effective_config(request: Request) -> dict[str, Any]:
    """probe 启动时合并后的有效配置（凭据已脱敏）。只读，不含写入能力。"""

    state = get_state(request)
    return await forward(state.probe, "GET", "/api/v1/config/effective")


@router.put("/config/draft", response_model=DraftResponse)
async def save_draft(request: Request, body: DraftBody) -> dict[str, Any]:
    state = get_state(request)
    normalized, revision, size = normalize_draft(body.content)
    row = state.store.put_draft(
        revision=revision,
        content=normalized,
        sha256=revision,
        size=size,
        created_at=int(time.time()),
    )
    state.store.prune_drafts(DEFAULT_KEEP_DRAFTS)
    return _draft_payload(row)


@router.get("/config/draft", response_model=DraftResponse)
async def read_draft(request: Request) -> dict[str, Any]:
    row = get_state(request).store.latest_draft()
    if row is None:
        raise ApiError(404, "draft_not_found", "no config draft has been saved yet")
    return _draft_payload(row)


@router.post("/config/validate", response_model=ValidateResponse)
async def validate_config(request: Request, body: ValidateBody) -> dict[str, Any]:
    state = get_state(request)
    if (body.content is None) == (body.revision is None):
        raise ApiError(
            400,
            "invalid_argument",
            "provide exactly one of content or revision",
        )
    if body.revision is not None:
        row = state.store.get_draft(body.revision)
        if row is None:
            raise ApiError(
                404,
                "draft_not_found",
                f"config draft {body.revision} does not exist",
            )
        content = row.content
        revision = row.revision
        # 旧草稿可能是升级前存下的脱敏正文：校验也要拒，不能送到 probe。
        reject_redacted_token(content)
    else:
        content = body.content or ""
        check_content_size(content)
        reject_redacted_token(content)
        revision = hashlib.sha256(_content_bytes(content)).hexdigest()

    result = await _call_helper(state, "config.validate_content", {"content": content})
    exit_code = result.get("exit_code")
    stderr_tail = result.get("stderr_tail")
    return {
        "revision": revision,
        "valid": result.get("valid") is True,
        "exit_code": exit_code if isinstance(exit_code, int) else 2,
        "stderr_tail": stderr_tail if isinstance(stderr_tail, str) else "",
    }


@router.post("/config/apply", response_model=ApplyResponse)
async def apply_config(request: Request, body: ApplyBody) -> dict[str, Any]:
    state = get_state(request)
    row = state.store.get_draft(body.revision)
    if row is None:
        raise ApiError(
            404, "draft_not_found", f"config draft {body.revision} does not exist"
        )
    # 升级前存下的脱敏草稿同样不能应用：先在落盘前拒，不动 helper。
    reject_redacted_token(row.content)
    params: dict[str, Any] = {"content": row.content, "restart": body.restart}
    # 空串表示「没有基线」：冻结的 BFF 契约（AC-76 / UI 用 revisions.active）把
    # expected_revision="" 当「不加乐观锁」，UI 的 mock 也是这个口径。
    #
    # helper 新语义把 "" 理解成「目标不存在」（会真做一次冲突判定），老版本则按非法
    # revision 回 400 invalid_params。两代 helper 的共同子集是「省略字段」，所以这里
    # 省略而不是送空串：既不会在旧 helper 上变成 400，也不会把「无基线」升级成
    # 「必须不存在」——那会让 UI 在空 active 上收到没预期的 409。
    if body.expected_revision:
        params["expected_revision"] = body.expected_revision
    result = await _call_helper(state, "config.apply", params, apply_path=True)
    # 应用成功后保留草稿（便于再校验/回滚展示），不删除。
    result["draft_revision"] = row.revision
    return result


@router.get("/config/revisions", response_model=RevisionsResponse)
async def list_revisions(request: Request) -> dict[str, Any]:
    state = get_state(request)
    return await _call_helper(state, "config.revisions", {})


@router.post("/config/revisions/{revision}/rollback", response_model=RollbackResponse)
async def rollback_config(
    request: Request,
    revision: str,
    body: RollbackBody,
) -> dict[str, Any]:
    if not _REVISION_RE.fullmatch(revision):
        raise ApiError(
            400,
            "invalid_argument",
            "revision must be 64 lowercase hex characters",
        )
    state = get_state(request)
    result = await _call_helper(
        state,
        "config.rollback",
        {"revision": revision, "restart": body.restart},
        apply_path=True,
    )
    return result


@router.post("/system/restart", response_model=RestartResponse)
async def restart_probe(request: Request) -> dict[str, Any]:
    state = get_state(request)
    return await _call_helper(state, "system.restart_probe", {})
