"""可选的 SPA 静态托管：只读磁盘上的 ``ui/dist``，不引入 Node、不写文件。

挂载在现有 API 路由之后，并且路由正则本身排除了 ``/api/**``：
静态层既拿不到 API 流量，也不会影响 Starlette 原本的尾部斜杠 307、405 与
未知路径的 JSON 封套 404。

安全口径：
- 只登记 GET/HEAD（FastAPI 不会自动给 API 路由补 HEAD，所以显式列出），
  POST/PUT 等写方法保持原有 404/405。
- 请求路径按 ``/`` 切段，拒绝 ``..``、``%2e`` 与 NUL；再 ``resolve()``，
  确认最终路径仍是 ``ui_dir`` 的后代，越界/越界符号链接一律拒绝。
- 目录不列清单：命中目录直接回 ``index.html``。
- 静态响应不带 Cookie。
"""

from __future__ import annotations

import logging
import mimetypes
from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response
from starlette.convertors import Convertor, register_url_convertor

INDEX_FILE = "index.html"
# 自定义路径转换器：路由正则直接排除 api 前缀，所以 /api/** 不会被静态挂载“吃掉”，
# 连 Starlette 的尾部斜杠 307 重定向、405、未知路径 404 封套全部保持原样。
UI_CONVERTOR = "ui_path"
API_PREFIX = "api"
UI_PATH_REGEX = rf"(?!{API_PREFIX}(?:/|$)).*"
ASSETS_PREFIX = "assets"
CACHE_IMMUTABLE = "public, max-age=31536000, immutable"
CACHE_NO_CACHE = "no-cache"
DEFAULT_MEDIA_TYPE = "application/octet-stream"

logger = logging.getLogger("manger")

Handler = Callable[[Request, str], Awaitable[Response]]


def resolve_ui_root(ui_dir: str) -> Path | None:
    """解析 ``MANGER_UI_DIR``；空/不可用只告警并返回 None，不创建任何目录。"""

    raw = ui_dir.strip()
    if not raw:
        return None
    try:
        root = Path(raw).expanduser().resolve()
    except (OSError, RuntimeError):  # pragma: no cover - 极端文件系统错误
        logger.warning("MANGER_UI_DIR cannot be resolved (%s); static UI disabled", raw)
        return None
    if not root.is_dir():
        logger.warning(
            "MANGER_UI_DIR is not an existing directory (%s); static UI disabled",
            root,
        )
        return None
    if not (root / INDEX_FILE).is_file():
        logger.warning(
            "MANGER_UI_DIR has no %s (%s); static UI disabled", INDEX_FILE, root
        )
        return None
    return root


def resolve_target(root: Path, full_path: str) -> Path | None:
    """把请求路径映射成 ``root`` 内的真实路径；越界返回 None。"""

    cleaned = full_path.replace("\\", "/")
    if "\x00" in cleaned:
        return None
    # 逆代理/服务器若未解码百分号转义，%2e%2e 等价于 ..：直接拒，不靠解码靠运气。
    if "%2e" in cleaned.lower():
        return None
    parts = [part for part in cleaned.split("/") if part not in {"", "."}]
    if any(part == ".." for part in parts):
        return None
    candidate = root.joinpath(*parts) if parts else root
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError):  # pragma: no cover - 极端文件系统错误
        return None
    # resolve() 已经解开符号链接，越界链接在这一步就会落到 root 之外。
    if resolved != root and not resolved.is_relative_to(root):
        return None
    return resolved


def _cache_control(relative: Path) -> str:
    return CACHE_IMMUTABLE if relative.parts[:1] == (ASSETS_PREFIX,) else CACHE_NO_CACHE


def static_response(root: Path, method: str, full_path: str) -> Response:
    """``root`` 内找文件；找不到（或越界）回退 ``index.html``，目录不列清单。"""

    resolved = resolve_target(root, full_path)
    if resolved is None:
        raise HTTPException(status_code=404, detail="Not Found")
    index = root / INDEX_FILE
    target = resolved if resolved.is_file() else index
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Not Found")
    headers = {
        "Cache-Control": _cache_control(target.relative_to(root)),
        "X-Content-Type-Options": "nosniff",
    }
    media_type = mimetypes.guess_type(target.name)[0] or DEFAULT_MEDIA_TYPE
    if method.upper() == "HEAD":
        return Response(status_code=200, media_type=media_type, headers=headers)
    return FileResponse(target, media_type=media_type, headers=headers)


def _make_handler(root: Path | None) -> Handler:
    async def ui_static(request: Request, full_path: str) -> Response:
        if root is None:
            raise HTTPException(status_code=404, detail="Not Found")
        return static_response(root, request.method, full_path)

    return ui_static


class UiPathConvertor(Convertor):
    """除 ``/api/**`` 以外的任意路径；保证静态层永远不会接管 API。"""

    regex = UI_PATH_REGEX

    def convert(self, value: str) -> str:
        return value

    def to_string(self, value: str) -> str:
        return value


def install_ui_static(app: FastAPI, ui_dir: str) -> None:
    """在已有路由之后挂载 SPA 托管；``ui_dir`` 为空时什么都不做。"""

    if not ui_dir.strip():
        return
    root = resolve_ui_root(ui_dir)
    register_url_convertor(UI_CONVERTOR, UiPathConvertor())
    app.add_api_route(
        f"/{{full_path:{UI_CONVERTOR}}}",
        _make_handler(root),
        # FastAPI 不会给 API 路由自动补 HEAD，这里显式登记（handler 里对 HEAD 只回头部）。
        methods=["GET", "HEAD"],
        include_in_schema=False,
        name="ui_static",
    )


__all__ = [
    "install_ui_static",
    "resolve_target",
    "resolve_ui_root",
    "static_response",
]
