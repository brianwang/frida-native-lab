from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from flab.runner import TARGET, LabError, build_target, frida_cli  # noqa: E402


@pytest.fixture(scope="session")
def built_target() -> Path:
    try:
        build_target()
    except LabError as error:
        pytest.fail(str(error))
    if not TARGET.is_file():
        pytest.fail(f"expected build artifact at {TARGET}")
    return TARGET


@pytest.fixture(scope="session")
def require_frida() -> str:
    cli = frida_cli()
    if cli is None:
        pytest.skip(
            "Frida CLI is not installed; scenario tests need it. "
            "Run: python3 -m venv .venv && . .venv/bin/activate && "
            "pip install -r requirements.txt"
        )
    return cli
