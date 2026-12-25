"""BFF 静态托管：SPA fallback、API 不被遮蔽、路径穿越与启动降级。"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from manger.__main__ import main
from manger.app import create_app
from manger.probe_client import ProbeClient
from manger.settings import Settings
from manger.static_ui import INDEX_FILE, UiPathConvertor, resolve_target, resolve_ui_root
from tests.conftest import ADMIN_PASSWORD, API, CSRF_HEADER, FakeProbe

INDEX_HTML = "<!doctype html><html><body><div id='root'>probe-ui</div></body></html>"
APP_JS = "console.log('probe-ui');"


def build_ui(root: Path) -> Path:
    """造一个最小 dist：index + assets/app.js + 子目录里的独立文件。"""

    (root / "assets").mkdir(parents=True)
    (root / INDEX_FILE).write_text(INDEX_HTML, encoding="utf-8")
    (root / "assets" / "app.js").write_text(APP_JS, encoding="utf-8")
    (root / "login.html").write_text("<!doctype html><title>login</title>", encoding="utf-8")
    return root


@contextmanager
def ui_client(settings: Settings, fake_probe: FakeProbe, ui_dir: str) -> Iterator[TestClient]:
    probe = ProbeClient(
        settings.probe_url, transport=httpx.MockTransport(fake_probe.handler)
    )
    app = create_app(replace(settings, ui_dir=ui_dir), probe=probe)
    with TestClient(app) as client:
        yield client


def test_serves_index_and_assets(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        index = client.get("/")
        asset = client.get("/assets/app.js")

    assert index.status_code == 200
    assert "probe-ui" in index.text
    assert index.headers["cache-control"] == "no-cache"
    # 静态响应不能顺手带上会话 Cookie。
    assert "set-cookie" not in index.headers
    assert asset.status_code == 200
    assert asset.text == APP_JS
    assert "immutable" in asset.headers["cache-control"]
    assert "javascript" in asset.headers["content-type"]


def test_serves_file_in_subdirectory(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        response = client.get("/login.html")
    assert response.status_code == 200
    assert "login" in response.text


@pytest.mark.parametrize("path", ["/rules", "/logs", "/settings", "/rules/42"])
def test_spa_fallback_serves_index(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path, path: str
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        response = client.get(path)
    assert response.status_code == 200
    assert "probe-ui" in response.text
    assert response.headers["content-type"].startswith("text/html")


def test_head_returns_headers_without_body(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        response = client.head("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-cache"
    assert response.content == b""


def test_healthz_not_shadowed(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        response = client.get(f"{API}/healthz")
        openapi = client.get(f"{API}/openapi.json")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert openapi.status_code == 200
    assert openapi.json()["info"]["title"].startswith("probe-ui")


def test_api_trailing_slash_redirect_is_untouched(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    """开静态托管后，/api/** 的尾部斜杠行为与原来一致（不是 SPA fallback）。"""

    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        response = client.get(f"{API}/healthz/", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"].endswith(f"{API}/healthz")


def test_unknown_api_path_is_json_404(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        response = client.get(f"{API}/does-not-exist")
        bare_api = client.get("/api")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["error"]["code"] == "not_found"
    assert bare_api.status_code == 404
    assert bare_api.json()["error"]["code"] == "not_found"


def test_overview_still_requires_session(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        response = client.get(f"{API}/overview")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"
    assert "probe-ui" not in response.text


def test_post_without_csrf_is_not_swallowed(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        unauthenticated = client.post(f"{API}/rules", json={"proto": "tcp"})
        # 未登录：CSRF 依赖链先给 401；登录后再看缺 CSRF 的 403。
        client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
        no_csrf = client.post(f"{API}/rules", json={"proto": "tcp"})
        with_csrf = client.post(
            f"{API}/rules",
            json={"proto": "tcp"},
            headers={CSRF_HEADER: "not-the-real-token"},
        )

    assert unauthenticated.status_code == 401
    assert unauthenticated.json()["error"]["code"] == "unauthenticated"
    assert no_csrf.status_code == 403
    assert no_csrf.json()["error"]["code"] == "csrf_invalid"
    assert with_csrf.status_code == 403


def test_write_to_spa_path_is_method_not_allowed(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        post = client.post("/rules", json={})
        put = client.put("/rules/1", json={})
    for response in (post, put):
        assert response.status_code in {404, 405}
        assert "probe-ui" not in response.text
        assert response.headers["content-type"].startswith("application/json")


@pytest.mark.parametrize(
    "path",
    [
        "/%2e%2e/%2e%2e/etc/passwd",
        "/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "/assets/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
        "/%2E%2E/%2E%2E/etc/passwd",
    ],
)
def test_traversal_is_rejected(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path, path: str
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        response = client.get(path)
    assert response.status_code in {403, 404}
    assert "root:" not in response.text
    assert "/bin/" not in response.text


def test_symlink_escape_is_rejected(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
    ui = build_ui(tmp_path / "ui")
    (ui / "leak.txt").symlink_to(secret)
    with ui_client(settings, fake_probe, str(ui)) as client:
        response = client.get("/leak.txt")
    assert response.status_code in {403, 404}
    assert "root:x:0:0" not in response.text


def test_directory_is_not_listed(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    ui = build_ui(tmp_path / "ui")
    with ui_client(settings, fake_probe, str(ui)) as client:
        response = client.get("/assets/")
    assert response.status_code == 200
    # 命中目录只回 index.html，绝不列文件名。
    assert "probe-ui" in response.text
    assert "app.js" not in response.text


def test_missing_ui_dir_degrades_to_json_404(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    missing = tmp_path / "no-such-ui"
    with ui_client(settings, fake_probe, str(missing)) as client:
        response = client.get("/")
        api = client.get(f"{API}/healthz")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["error"]["code"] == "not_found"
    assert api.status_code == 200
    # 启动只告警，不创建目录。
    assert not missing.exists()


def test_ui_dir_without_index_degrades_to_json_404(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    ui = tmp_path / "ui"
    (ui / "assets").mkdir(parents=True)
    (ui / "assets" / "app.js").write_text(APP_JS, encoding="utf-8")
    with ui_client(settings, fake_probe, str(ui)) as client:
        root = client.get("/")
        asset = client.get("/assets/app.js")
    assert root.status_code == 404
    assert root.json()["error"]["code"] == "not_found"
    assert asset.status_code == 404


def test_empty_ui_dir_keeps_previous_behaviour(
    settings: Settings, fake_probe: FakeProbe
) -> None:
    with ui_client(settings, fake_probe, "") as client:
        root = client.get("/")
        unknown = client.get(f"{API}/does-not-exist")
    for response in (root, unknown):
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "not_found"


def test_resolve_ui_root_expands_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build_ui(tmp_path / "ui")
    monkeypatch.setenv("HOME", str(tmp_path))
    assert resolve_ui_root("") is None
    assert resolve_ui_root("   ") is None
    resolved = resolve_ui_root("~/ui")
    assert resolved == (tmp_path / "ui").resolve()
    assert resolve_ui_root(str(tmp_path / "missing")) is None


def test_resolve_target_guards(tmp_path: Path) -> None:
    ui = build_ui(tmp_path / "ui")
    root = ui.resolve()
    assert resolve_target(root, "assets/app.js") == root / "assets" / "app.js"
    assert resolve_target(root, "") == root
    # 前导/重复斜杠只会被当成 root 内的相对路径，不会变成系统绝对路径。
    assert resolve_target(root, "//etc/passwd") == root / "etc" / "passwd"
    assert resolve_target(root, "../secret.txt") is None
    assert resolve_target(root, "..\\secret.txt") is None
    assert resolve_target(root, "assets/%2e%2e/secret.txt") is None
    assert resolve_target(root, "a\x00b") is None


def test_from_env_reads_ui_dir() -> None:
    assert Settings.from_env({}).ui_dir == ""
    assert Settings.from_env({"MANGER_UI_DIR": "/opt/probe-ui/ui"}).ui_dir == "/opt/probe-ui/ui"


def test_ui_path_convertor_roundtrip() -> None:
    convertor = UiPathConvertor()
    assert convertor.regex.startswith("(?!api")
    assert convertor.convert("rules/42") == "rules/42"
    assert convertor.to_string("rules/42") == "rules/42"


def test_check_mode_reports_ui_dir_without_creating_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ui = tmp_path / "nested" / "ui"
    monkeypatch.setenv("MANGER_UI_DIR", str(ui))
    monkeypatch.setenv("MANGER_DB_PATH", str(tmp_path / "nested" / "manger.db"))
    monkeypatch.delenv("MANGER_ADMIN_PASSWORD", raising=False)

    assert main(["--check"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["ui_dir"] == str(ui)
    assert not ui.exists()
