"""测试夹具：假 probe 二进制、记录型 runner、临时配置目录。

全部用例都不需要 root：真实 chown 到 `probe-ui`、真实 `systemctl restart`
由 T-38 在验收机执行，CI 只跑这些可注入的单元/集成测试。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import textwrap
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest


@dataclass(frozen=True)
class RecordedRun:
    argv: list[str]
    timeout: float
    env: Mapping[str, str] | None


class FakeRunner:
    """`subprocess.run` 的替身：记录每次 argv/timeout/env，可按需报错。"""

    def __init__(
        self,
        *,
        returncode: int = 0,
        stdout: bytes = b"",
        stderr: bytes = b"",
        raises: BaseException | None = None,
    ) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.raises = raises
        self.calls: list[RecordedRun] = []

    def __call__(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        self.calls.append(
            RecordedRun(argv=[str(item) for item in argv], timeout=timeout, env=env)
        )
        if self.raises is not None:
            raise self.raises
        return subprocess.CompletedProcess(
            args=[str(item) for item in argv],
            returncode=self.returncode,
            stdout=self.stdout,
            stderr=self.stderr,
        )

    @property
    def last_argv(self) -> list[str]:
        assert self.calls, "runner was never called"
        return self.calls[-1].argv


class SequencedRunner(FakeRunner):
    """按调用顺序返回不同退出码：apply（校验成功 + systemctl 失败）这类两段式用例。"""

    def __init__(self, returncodes: Sequence[int], *, stderr: bytes = b"") -> None:
        super().__init__()
        self._returncodes = list(returncodes)
        self._sequenced_stderr = stderr

    def __call__(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        index = len(self.calls)
        self.returncode = self._returncodes[min(index, len(self._returncodes) - 1)]
        self.stderr = self._sequenced_stderr
        return super().__call__(argv, timeout=timeout, env=env)


@pytest.fixture
def short_dir() -> Iterator[Path]:
    """短路径目录：AF_UNIX `sun_path` 只有 107 字节，pytest 的 tmp_path 会超限。"""

    directory = Path(tempfile.mkdtemp(prefix="ph-"))
    try:
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)


@pytest.fixture
def config_dir(tmp_path: Path) -> Path:
    """`/xbits/etc` 的测试替身。"""

    base = tmp_path / "xbits" / "etc"
    base.mkdir(parents=True)
    (base / "probe.json").write_text('{"capture":{"interface":"any"}}\n', encoding="utf-8")
    return base


@pytest.fixture
def probe_stub(tmp_path: Path) -> Path:
    """可执行的 `probe` 替身：`--check` 校验会检查它存在且可执行。"""

    stub = tmp_path / "probe-stub"
    stub.write_text(
        textwrap.dedent(
            """\
            #!/bin/sh
            # 只用于配置校验路径，不实现任何 probe 语义。
            exit 0
            """
        ),
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return stub


@pytest.fixture
def runner() -> FakeRunner:
    return FakeRunner()


def current_ids() -> tuple[str, str]:
    """当前用户的 uid/gid 字符串：CI 里 `probe-ui` 不存在也能测。"""

    return str(os.getuid()), str(os.getgid())
