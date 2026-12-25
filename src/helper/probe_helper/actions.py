"""固定动作白名单：helper 的全部特权面都在这个文件里。

纪律（改这个文件前先读 DESIGN.md）：

* 只有 ``SPECS`` 里登记的动作可以被调用；未知动作直接 404，不做前缀匹配。
* 每个动作的参数集合是固定的；多传一个字段就 400，不“宽容地忽略”。
* 只允许 ``subprocess.run([argv...])`` 形式：list argv、capture_output、超时硬失败，
  永远不交给 shell 解释（CI 的 privilege guard 会扫这行，换个说法前先读 DESIGN §6）。
* 子进程环境是白名单（``PATH`` + ``PROBE_API_TOKEN``），不继承 helper 的整套 env。
* 路径先 ``realpath`` 再判定是否落在 ``/xbits/etc`` 内，``..``/符号链接越界/非
  ``.json`` 一律拒绝。
* ``config.apply``/``config.rollback`` 不接受 path：正式落点固定 ``CONFIG_TARGET``，
  写入细节见 ``configstore.py``（DESIGN §7）。
"""

from __future__ import annotations

import os
import stat
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Final

from . import SERVICE_NAME, __version__
from .configstore import (
    KEEP_REVISIONS,
    LOCK_TIMEOUT_S,
    ConfigStore,
    effective_max_content_bytes,
)
from .errors import (
    ApplyBusyError,
    ConfigInvalidError,
    InvalidContentError,
    InvalidParamsError,
    PathNotAllowedError,
    RevisionConflictError,
    UnknownActionError,
    UnsupportedError,
    UpstreamFailedError,
    UpstreamTimeoutError,
)
from .proc import (
    STDERR_TAIL_CHARS,
    Runner,
    execute,
    redact_secrets,
    run_command,
    subprocess_env,
    systemctl_env,
    tail_text,
)
from .protocol import MAX_FRAME_BYTES, ProtocolError
from .settings import (
    APPLY_LOCK_PATH,
    CONFIG_DIR,
    CONFIG_SUFFIX,
    CONFIG_TARGET,
    DRAFTS_DIR,
    PROBE_UNIT,
    REVISIONS_DIR,
    SYSTEMCTL_BIN,
)

MAX_PATH_CHARS: Final = 4096
_NO_OPTIONAL_PARAMS: Final[frozenset[str]] = frozenset()


def validate_config_path(
    raw: object,
    *,
    base: str = CONFIG_DIR,
    require_exists: bool = True,
) -> str:
    """把请求里的 ``path`` 收敛成 ``/xbits/etc`` 内的真实路径，否则抛错。"""

    if not isinstance(raw, str):
        raise InvalidParamsError("path must be a string")
    if not raw:
        raise InvalidParamsError("path must not be empty")
    if len(raw) > MAX_PATH_CHARS:
        raise InvalidParamsError(f"path must be at most {MAX_PATH_CHARS} characters")
    if any(char in raw for char in ("\x00", "\n", "\r", "\t")):
        raise PathNotAllowedError("path must not contain control characters")
    if not raw.startswith("/"):
        raise PathNotAllowedError("path must be absolute")
    parts = PurePosixPath(raw).parts
    if ".." in parts:
        raise PathNotAllowedError("path must not contain '..' segments")
    if not raw.endswith(CONFIG_SUFFIX):
        raise PathNotAllowedError(f"path must end with {CONFIG_SUFFIX}")

    base_real = os.path.realpath(base)
    real = os.path.realpath(raw)
    if real != base_real and not real.startswith(base_real + os.sep):
        raise PathNotAllowedError(f"path must resolve inside {base}")
    if real == base_real:
        raise PathNotAllowedError("path must point at a file, not the config directory itself")
    if not real.endswith(CONFIG_SUFFIX):
        raise PathNotAllowedError(f"path must resolve to a {CONFIG_SUFFIX} file")
    if require_exists:
        try:
            info = os.stat(real)
        except FileNotFoundError as exc:
            raise PathNotAllowedError(f"config file does not exist: {real}") from exc
        except OSError as exc:
            raise PathNotAllowedError(f"config file is not readable: {real}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise PathNotAllowedError(f"path must be a regular file: {real}")
    return real


@dataclass(frozen=True)
class ActionSpec:
    """白名单登记项：``params`` 是允许的键集合，``optional`` 是其中可省略的键。

    ``implemented=False`` 的动作返回 501；目前所有登记动作都已实现，保留字段是
    为了让“先登记协议、后补实现”的节奏仍然可见。
    """

    name: str
    params: frozenset[str]
    implemented: bool
    description: str
    optional: frozenset[str] = _NO_OPTIONAL_PARAMS

    @property
    def required(self) -> frozenset[str]:
        return self.params - self.optional


SPECS: Final[tuple[ActionSpec, ...]] = (
    ActionSpec(
        name="config.validate",
        params=frozenset({"path"}),
        implemented=True,
        description="probe --check-config <path>（路径必须在 /xbits/etc 内）",
    ),
    ActionSpec(
        name="config.validate_content",
        params=frozenset({"content"}),
        implemented=True,
        description="草稿落到 /run/probe-helper/drafts/*.json 后跑 probe --check-config，随即删除",
    ),
    ActionSpec(
        name="config.apply",
        params=frozenset({"content", "expected_revision", "restart"}),
        implemented=True,
        optional=frozenset({"expected_revision", "restart"}),
        description="校验 → 备份 → 原子替换 /xbits/etc/probe.json（受 HELPER_ALLOW_CONFIG_APPLY）",
    ),
    ActionSpec(
        name="config.revisions",
        params=frozenset(),
        implemented=True,
        description="列出 .revisions/ 下的备份（不含内容）与当前 revision",
    ),
    ActionSpec(
        name="config.rollback",
        params=frozenset({"revision", "restart"}),
        implemented=True,
        optional=frozenset({"restart"}),
        description="把指定 revision 的备份当新内容 apply 一次",
    ),
    ActionSpec(
        name="system.restart_probe",
        params=frozenset(),
        implemented=True,
        description="systemctl restart probe.service（受 HELPER_ALLOW_RESTART 控制）",
    ),
    ActionSpec(
        name="ping",
        params=frozenset(),
        implemented=True,
        description="连通性与版本探测",
    ),
)

REGISTRY: Final[dict[str, ActionSpec]] = {spec.name: spec for spec in SPECS}


class Actions:
    """白名单执行器；构造后不可变，避免运行期被追加动作。"""

    def __init__(
        self,
        *,
        probe_bin: str,
        allow_restart: bool = False,
        allow_config_apply: bool = True,
        config_dir: str = CONFIG_DIR,
        config_target: str = CONFIG_TARGET,
        revisions_dir: str = REVISIONS_DIR,
        drafts_dir: str = DRAFTS_DIR,
        lock_path: str = APPLY_LOCK_PATH,
        config_gid: int | None = None,
        subprocess_timeout_s: float = 10.0,
        lock_timeout_s: float = LOCK_TIMEOUT_S,
        max_content_bytes: int | None = None,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        keep_revisions: int = KEEP_REVISIONS,
        runner: Runner | None = None,
        systemctl_bin: str = SYSTEMCTL_BIN,
    ) -> None:
        self._probe_bin = probe_bin
        self._allow_restart = allow_restart
        self._allow_config_apply = allow_config_apply
        self._config_dir = config_dir
        self._timeout_s = subprocess_timeout_s
        self._runner: Runner = run_command if runner is None else runner
        self._systemctl_bin = systemctl_bin
        resolved_max_content = (
            effective_max_content_bytes(max_frame_bytes)
            if max_content_bytes is None
            else max_content_bytes
        )
        self._store = ConfigStore(
            probe_bin=probe_bin,
            config_target=config_target,
            revisions_dir=revisions_dir,
            drafts_dir=drafts_dir,
            lock_path=lock_path,
            config_gid=config_gid,
            subprocess_timeout_s=subprocess_timeout_s,
            lock_timeout_s=lock_timeout_s,
            keep_revisions=keep_revisions,
            max_content_bytes=resolved_max_content,
            runner=self._runner,
        )

    @property
    def actions(self) -> tuple[str, ...]:
        return tuple(spec.name for spec in SPECS)

    def ensure_runtime_dirs(self) -> None:
        """启动时创建草稿/锁目录（``--check`` 不调用）。"""

        self._store.ensure_runtime_dirs()

    def invoke(self, action: str, params: Mapping[str, Any]) -> dict[str, Any]:
        spec = REGISTRY.get(action)
        if spec is None:
            raise UnknownActionError(f"unknown action {action!r}")
        if not spec.implemented:
            raise UnsupportedError(f"action {action!r} is not implemented yet")
        self._check_params(spec, params)
        if action == "ping":
            return self._ping()
        if action == "config.validate":
            return self._config_validate(params["path"])
        if action == "config.validate_content":
            return self._store.validate_content(params["content"])
        if action == "config.apply":
            return self._config_apply(params)
        if action == "config.revisions":
            return self._store.revisions()
        if action == "config.rollback":
            return self._config_rollback(params)
        if action == "system.restart_probe":
            return self._restart_probe()
        # 登记了但分派链没覆盖：明确拒绝，绝不兜底调用 restart。
        raise UnsupportedError(f"action {action!r} is registered but has no dispatch branch")

    def _check_params(self, spec: ActionSpec, params: Mapping[str, Any]) -> None:
        if not isinstance(params, Mapping):
            raise InvalidParamsError("params must be a mapping")
        extra = sorted(str(key) for key in params if key not in spec.params)
        missing = sorted(spec.required - set(params))
        if extra:
            raise InvalidParamsError(
                f"action {spec.name!r} takes no extra params, got: {', '.join(extra)}"
            )
        if missing:
            raise InvalidParamsError(
                f"action {spec.name!r} requires: {', '.join(missing)}"
            )

    def _ping(self) -> dict[str, Any]:
        return {"pong": True, "service": SERVICE_NAME, "version": __version__}

    def _config_validate(self, raw_path: object) -> dict[str, Any]:
        real = validate_config_path(raw_path, base=self._config_dir)
        argv = [self._probe_bin, "--check-config", real]
        completed = self._run(argv, env=subprocess_env())
        exit_code = completed.returncode
        stderr_tail = redact_secrets(tail_text(completed.stderr or b""))
        if exit_code not in (0, 2):
            raise UpstreamFailedError(
                f"probe --check-config exited with {exit_code}: {stderr_tail[-512:]}"
            )
        return {
            "path": real,
            "exit_code": exit_code,
            "valid": exit_code == 0,
            "stderr_tail": stderr_tail,
        }

    def _config_apply(self, params: Mapping[str, Any]) -> dict[str, Any]:
        self._require_apply_enabled("config.apply")
        restart = self._restart_flag(params)
        result = self._store.apply(
            params["content"],
            expected_revision=params.get("expected_revision"),
        )
        return self._maybe_restart(result, restart=restart)

    def _config_rollback(self, params: Mapping[str, Any]) -> dict[str, Any]:
        self._require_apply_enabled("config.rollback")
        restart = self._restart_flag(params)
        result = self._store.rollback(params["revision"])
        return self._maybe_restart(result, restart=restart)

    def _require_apply_enabled(self, action: str) -> None:
        if not self._allow_config_apply:
            raise UnsupportedError(
                f"{action} is disabled; set HELPER_ALLOW_CONFIG_APPLY=1 to enable"
            )

    @staticmethod
    def _restart_flag(params: Mapping[str, Any]) -> bool:
        raw = params.get("restart", False)
        if not isinstance(raw, bool):
            raise InvalidParamsError("restart must be a boolean")
        return raw

    def _maybe_restart(
        self, result: dict[str, Any], *, restart: bool
    ) -> dict[str, Any]:
        """``restart=true`` 且开关打开才重启；否则 ``restarted=false``（契约如此）。"""

        if not restart or not self._allow_restart:
            return result
        try:
            self._restart_probe()
        except ProtocolError as exc:
            # 磁盘上已经是新内容了，错误信息必须说清楚，避免 BFF 以为没写成功。
            raise UpstreamFailedError(
                f"config applied as revision {result['revision']} but restart failed: "
                f"{exc.message}"
            ) from exc
        result["restarted"] = True
        return result

    def _restart_probe(self) -> dict[str, Any]:
        if not self._allow_restart:
            raise UnsupportedError(
                "system.restart_probe is disabled; set HELPER_ALLOW_RESTART=1 to enable"
            )
        argv = [self._systemctl_bin, "restart", PROBE_UNIT]
        completed = self._run(argv, env=systemctl_env())
        exit_code = completed.returncode
        stderr_tail = redact_secrets(tail_text(completed.stderr or b""))
        if exit_code != 0:
            raise UpstreamFailedError(
                f"systemctl restart {PROBE_UNIT} exited with {exit_code}: {stderr_tail[-512:]}"
            )
        return {"unit": PROBE_UNIT, "exit_code": exit_code, "stderr_tail": stderr_tail}

    def _run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
    ) -> subprocess.CompletedProcess[bytes]:
        return execute(self._runner, argv, timeout=self._timeout_s, env=env)


__all__ = [
    "REGISTRY",
    "SPECS",
    "STDERR_TAIL_CHARS",
    "ActionSpec",
    "Actions",
    "ApplyBusyError",
    "ConfigInvalidError",
    "InvalidContentError",
    "InvalidParamsError",
    "PathNotAllowedError",
    "RevisionConflictError",
    "Runner",
    "UnknownActionError",
    "UnsupportedError",
    "UpstreamFailedError",
    "UpstreamTimeoutError",
    "run_command",
    "subprocess_env",
    "systemctl_env",
    "tail_text",
    "validate_config_path",
]
