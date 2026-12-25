"""Test path setup and shared fixtures for the OCSF contract tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

BASE_DIR = Path(__file__).resolve().parents[1]
TOOLS_DIR = BASE_DIR / "tools"
TESTS_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = BASE_DIR / "fixtures"

for path in (str(TOOLS_DIR), str(TESTS_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)


def load_json(path: Path | str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def base_dir() -> Path:
    return BASE_DIR


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return FIXTURES_DIR


@pytest.fixture(scope="session")
def contract() -> Any:
    from probe_ocsf.contract import CONTRACT

    return CONTRACT
