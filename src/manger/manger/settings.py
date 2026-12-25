"""配置：环境变量 -> Settings，纯校验，不触碰文件系统与网络。"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from urllib.parse import urlparse

DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "::1")

TRUE_WORDS = frozenset({"1", "true", "yes", "on"})
FALSE_WORDS = frozenset({"0", "false", "no", "off"})


class ConfigError(ValueError):
    """配置非法。CLI 以退出码 2 结束。"""


def is_loopback_host(host: str) -> bool:
    """回环判断：IP 走 ipaddress，主机名只接受 localhost 及其子域。"""

    candidate = host.strip().strip("[]").lower()
    if not candidate:
        return False
    if candidate == "localhost" or candidate.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def valid_probe_token(token: str) -> bool:
    """与 probe 侧一致：空 = 关闭鉴权；否则 16..512 个可打印非空白 ASCII。"""

    if not token:
        return True
    if not 16 <= len(token) <= 512:
        return False
    return all(33 <= ord(char) <= 126 for char in token)


def origin_allowed(origin: str, allowed: tuple[str, ...]) -> bool:
    """写请求的 Origin 必须落在回环白名单内（防跨站简单请求）。"""

    parsed = urlparse(origin)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False
    return host_header_allowed(parsed.netloc, allowed)


def host_header_allowed(header_value: str, allowed: tuple[str, ...]) -> bool:
    """校验 Host 头：去掉端口与 IPv6 方括号后必须命中白名单。"""

    raw = header_value.strip()
    if not raw:
        return False
    allowed_lower = {item.lower() for item in allowed}
    if raw.startswith("["):
        end = raw.find("]")
        if end <= 0:
            return False
        return raw[1:end].lower() in allowed_lower
    host = raw.rsplit(":", 1)[0] if raw.count(":") == 1 else raw
    return host.lower() in allowed_lower


def _env_text(env: Mapping[str, str], key: str, default: str) -> str:
    value = env.get(key)
    if value is None or value.strip() == "":
        return default
    return value.strip()


def _env_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw.strip(), 10)
    except ValueError as exc:
        raise ConfigError(f"{key} must be an integer") from exc


def _env_float(env: Mapping[str, str], key: str, default: float) -> float:
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{key} must be a number") from exc


def _env_bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in TRUE_WORDS:
        return True
    if value in FALSE_WORDS:
        return False
    raise ConfigError(f"{key} must be a boolean")


def _env_hosts(env: Mapping[str, str], key: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    items = tuple(item.strip() for item in raw.split(",") if item.strip())
    if not items:
        raise ConfigError(f"{key} must list at least one host")
    return items


@dataclass(frozen=True, slots=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 8080
    probe_url: str = "http://127.0.0.1:8787"
    probe_unit: str = "probe.service"
    # 与 probe 的 api.token / PROBE_API_TOKEN 相同；空表示 probe 未启用 Bearer 鉴权。
    probe_token: str = ""
    db_path: str = "/var/lib/probe-ui/manger.db"
    # root helper 的 Unix socket：配置校验/应用/回滚/重启都经它执行，BFF 不持 root。
    helper_socket: str = "/run/probe-helper.sock"
    helper_timeout_s: float = 10.0
    session_ttl_s: int = 28800
    probe_timeout_s: float = 3.0
    sample_interval_s: float = 5.0
    sample_retention_s: int = 3600
    # 采样落库保留期：内存环形缓冲只留 sample_retention_s，
    # 历史查询的真实窗口由这里撑大（默认 24h）。
    sample_persist_retention_s: int = 86400
    enable_sampler: bool = True
    min_password_len: int = 12
    max_upstream_body: int = 1048576
    probe_max_concurrency: int = 4
    # 仅当 BFF 端口由本机受信反向代理（如 nginx）转发时才打开；
    # 打开后登录限速按 X-Forwarded-For 的首个地址分桶。
    trust_proxy: bool = False
    log_limit_max: int = 500
    # 同一时刻允许的 SSE 日志流（= 并发 `journalctl --follow` 子进程）上限。
    # 已登录会话也不能无限制起跟随进程，否则一次刷新就能把机器压住（QA S3）。
    log_stream_max: int = 4
    cookie_name: str = "probe_ui_session"
    cookie_secure: bool = False
    admin_username: str = "admin"
    allowed_hosts: tuple[str, ...] = DEFAULT_ALLOWED_HOSTS
    # 前端构建产物目录（ui/dist）。空 = 不托管静态资源，行为与只有 API 时完全一致。
    # 只在 create_app 里解析成绝对路径；校验阶段不要求目录存在（--check 不碰磁盘）。
    ui_dir: str = ""

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        source: Mapping[str, str] = os.environ if env is None else env
        # slots=True 的 dataclass 没有类级默认值属性，默认值只能从实例读取。
        defaults = cls()
        return cls(
            host=_env_text(source, "MANGER_HOST", defaults.host),
            port=_env_int(source, "MANGER_PORT", defaults.port),
            probe_url=_env_text(source, "MANGER_PROBE_URL", defaults.probe_url),
            probe_unit=_env_text(source, "MANGER_PROBE_UNIT", defaults.probe_unit),
            probe_token=_env_text(source, "MANGER_PROBE_TOKEN", defaults.probe_token),
            db_path=_env_text(source, "MANGER_DB_PATH", defaults.db_path),
            helper_socket=_env_text(
                source, "MANGER_HELPER_SOCKET", defaults.helper_socket
            ),
            helper_timeout_s=_env_float(
                source, "MANGER_HELPER_TIMEOUT_S", defaults.helper_timeout_s
            ),
            session_ttl_s=_env_int(source, "MANGER_SESSION_TTL_S", defaults.session_ttl_s),
            probe_timeout_s=_env_float(
                source, "MANGER_PROBE_TIMEOUT_S", defaults.probe_timeout_s
            ),
            sample_interval_s=_env_float(
                source, "MANGER_SAMPLE_INTERVAL_S", defaults.sample_interval_s
            ),
            sample_retention_s=_env_int(
                source, "MANGER_SAMPLE_RETENTION_S", defaults.sample_retention_s
            ),
            sample_persist_retention_s=_env_int(
                source,
                "MANGER_SAMPLE_PERSIST_RETENTION_S",
                defaults.sample_persist_retention_s,
            ),
            enable_sampler=_env_bool(source, "MANGER_ENABLE_SAMPLER", defaults.enable_sampler),
            min_password_len=_env_int(
                source, "MANGER_MIN_PASSWORD_LEN", defaults.min_password_len
            ),
            max_upstream_body=_env_int(
                source, "MANGER_MAX_UPSTREAM_BODY", defaults.max_upstream_body
            ),
            probe_max_concurrency=_env_int(
                source, "MANGER_PROBE_MAX_CONCURRENCY", defaults.probe_max_concurrency
            ),
            trust_proxy=_env_bool(source, "MANGER_TRUST_PROXY", defaults.trust_proxy),
            log_limit_max=_env_int(source, "MANGER_LOG_LIMIT_MAX", defaults.log_limit_max),
            log_stream_max=_env_int(
                source, "MANGER_LOG_STREAM_MAX", defaults.log_stream_max
            ),
            cookie_name=_env_text(source, "MANGER_COOKIE_NAME", defaults.cookie_name),
            cookie_secure=_env_bool(source, "MANGER_COOKIE_SECURE", defaults.cookie_secure),
            admin_username=_env_text(source, "MANGER_ADMIN_USERNAME", defaults.admin_username),
            allowed_hosts=_env_hosts(source, "MANGER_ALLOWED_HOSTS", defaults.allowed_hosts),
            ui_dir=_env_text(source, "MANGER_UI_DIR", defaults.ui_dir),
        )

    def validate(self) -> None:
        """全部失败都以 ConfigError 抛出，一次只报第一条。"""

        if not is_loopback_host(self.host):
            raise ConfigError("MANGER_HOST must be a loopback address (e.g. 127.0.0.1)")
        if not (1 <= self.port <= 65535):
            raise ConfigError("MANGER_PORT must be within 1..65535")

        parsed = urlparse(self.probe_url)
        if parsed.scheme not in {"http", "https"}:
            raise ConfigError("MANGER_PROBE_URL must use http or https")
        probe_host = parsed.hostname or ""
        if not is_loopback_host(probe_host):
            raise ConfigError("MANGER_PROBE_URL must point at a loopback address")
        if parsed.port is not None and not (1 <= parsed.port <= 65535):
            raise ConfigError("MANGER_PROBE_URL has an invalid port")

        if not valid_probe_token(self.probe_token):
            raise ConfigError(
                "MANGER_PROBE_TOKEN must be 16..512 printable non-whitespace ASCII characters"
            )
        if not self.db_path.strip():
            raise ConfigError("MANGER_DB_PATH must not be empty")
        # socket 路径不存在不阻止启动（helper 可能后装/后启），只校验形态；
        # AF_UNIX 的 sun_path 只有 108 字节，这里按 helper 自己的 100 字节上限收紧。
        if not self.helper_socket.startswith("/"):
            raise ConfigError("MANGER_HELPER_SOCKET must be an absolute path")
        if "\x00" in self.helper_socket:
            raise ConfigError("MANGER_HELPER_SOCKET must not contain NUL bytes")
        if len(self.helper_socket.encode("utf-8")) > 100:
            raise ConfigError("MANGER_HELPER_SOCKET must be at most 100 bytes")
        if not (0 < self.helper_timeout_s <= 60):
            raise ConfigError("MANGER_HELPER_TIMEOUT_S must be within 0..60")
        if self.session_ttl_s < 60:
            raise ConfigError("MANGER_SESSION_TTL_S must be >= 60")
        if self.probe_timeout_s <= 0:
            raise ConfigError("MANGER_PROBE_TIMEOUT_S must be > 0")
        if self.sample_interval_s <= 0:
            raise ConfigError("MANGER_SAMPLE_INTERVAL_S must be > 0")
        if self.sample_retention_s < 60:
            raise ConfigError("MANGER_SAMPLE_RETENTION_S must be >= 60")
        if self.sample_retention_s < self.sample_interval_s:
            raise ConfigError("MANGER_SAMPLE_RETENTION_S must be >= MANGER_SAMPLE_INTERVAL_S")
        if self.sample_retention_s > 7 * 24 * 3600:
            raise ConfigError("MANGER_SAMPLE_RETENTION_S must be <= 604800")
        if self.sample_persist_retention_s < self.sample_retention_s:
            raise ConfigError(
                "MANGER_SAMPLE_PERSIST_RETENTION_S must be >= MANGER_SAMPLE_RETENTION_S"
            )
        if self.sample_persist_retention_s > 7 * 24 * 3600:
            raise ConfigError("MANGER_SAMPLE_PERSIST_RETENTION_S must be <= 604800")
        if self.min_password_len < 8:
            raise ConfigError("MANGER_MIN_PASSWORD_LEN must be >= 8")
        if self.max_upstream_body < 1024:
            raise ConfigError("MANGER_MAX_UPSTREAM_BODY must be >= 1024")
        if not (1 <= self.probe_max_concurrency <= 32):
            raise ConfigError("MANGER_PROBE_MAX_CONCURRENCY must be within 1..32")
        if self.log_limit_max < 1:
            raise ConfigError("MANGER_LOG_LIMIT_MAX must be >= 1")
        if not (1 <= self.log_stream_max <= 32):
            raise ConfigError("MANGER_LOG_STREAM_MAX must be within 1..32")
        if not self.cookie_name.strip():
            raise ConfigError("MANGER_COOKIE_NAME must not be empty")
        if not self.admin_username.strip():
            raise ConfigError("MANGER_ADMIN_USERNAME must not be empty")
        if not self.allowed_hosts:
            raise ConfigError("MANGER_ALLOWED_HOSTS must not be empty")
        # ui_dir 为空表示不托管 UI；非空时目录是否存在只告警不报错（部署顺序可能反过来），
        # 所以这里不做存在性/可读性校验，避免 --check 在未部署 dist 的机器上失败。

    def with_overrides(self, *, host: str | None = None, port: int | None = None) -> Settings:
        """CLI 覆盖后仍走同一套校验。"""

        result = self
        if host is not None:
            result = replace(result, host=host)
        if port is not None:
            result = replace(result, port=port)
        return result
