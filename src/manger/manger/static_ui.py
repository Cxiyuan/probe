"""可选的 SPA 静态托管：只读磁盘上的 ``ui/dist``，不引入 Node、不写文件。

挂载在现有 API 路由之后，并且路由正则本身排除了 ``/api/**``：
静态层既拿不到 API 流量，也不会影响 Starlette 原本的尾部斜杠 307、405 与
未知路径的 JSON 封套 404。

安全口径：
- 只登记 GET/HEAD（FastAPI 不会自动给 API 路由补 HEAD，所以显式列出），
  POST/PUT 等写方法保持原有 404/405。
- 路由正则只认得**小写** ``api/`` 前缀；``/API/x``、``/./api/x``、``//api/x``
  仍会匹配到静态路由。因此静态入口先归一化路径（折叠空段与 ``.``、首段转小写
  比较）再判 API 前缀，这些拼写一律回 JSON 404，不能掉进 SPA fallback。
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


def path_segments(full_path: str) -> list[str]:
    """按 ``/`` 切段并折叠空段与 ``.``；反斜杠当分隔符处理。"""

    cleaned = full_path.replace("\\", "/")
    return [part for part in cleaned.split("/") if part not in {"", "."}]


def is_api_path(full_path: str) -> bool:
    """归一化后首段大小写不敏感地等于 ``api``。

    路由正则里的 ``(?!api(?:/|$))`` 只挡得住全小写写法；``/API/x``、``/./api/x``、
    ``//api/x`` 都会走到静态 handler 里。这里按与路由正则同一口径（归一化后再比较）
    把 API 前缀拦掉，保证任何拼写的不存在的 API 都是 JSON 404，而不是 index.html。
    """

    segments = path_segments(full_path)
    return bool(segments) and segments[0].lower() == API_PREFIX


def resolve_target(root: Path, full_path: str) -> Path | None:
    """把请求路径映射成 ``root`` 内的真实路径；越界返回 None。"""

    cleaned = full_path.replace("\\", "/")
    if "\x00" in cleaned:
        return None
    # 逆代理/服务器若未解码百分号转义，%2e%2e 等价于 ..：直接拒，不靠解码靠运气。
    if "%2e" in cleaned.lower():
        return None
    parts = path_segments(cleaned)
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
    """``root`` 内找文件；找不到（或越界）回退 ``index.html``，目录不列清单。

    API 前缀的判断放在这里（静态处理入口），而不是只依赖路由正则：正则只挡小写
    ``/api``，大小写/``.``/重复斜杠的变体必须在这里归一化后拒绝。
    """

    if is_api_path(full_path):
        raise HTTPException(status_code=404, detail="Not Found")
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
    """除小写 ``/api/**`` 以外的任意路径。

    这是第一道闸门（让 API 路由先匹配、保留 307/405 原样）；大小写与 ``.``/重复
    斜杠的变体由 ``static_response`` 里的 ``is_api_path`` 兜底成 JSON 404。
    """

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
    "is_api_path",
    "path_segments",
    "resolve_target",
    "resolve_ui_root",
    "static_response",
]
