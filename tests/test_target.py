from __future__ import annotations

import os
import subprocess
from pathlib import Path

from flab.runner import FLAG, LICENSE_SECRET

WRONG_LICENSE = "wrong-license"


def _run(target: Path, args: list[str], state: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["VAULT_STATE_FILE"] = str(state)
    return subprocess.run(
        [str(target), *args],
        capture_output=True,
        text=True,
        timeout=10,
        env=env,
    )


def test_build_produces_executable(built_target: Path) -> None:
    assert built_target.is_file()
    assert os.access(built_target, os.X_OK)


def test_flag_is_not_plaintext_but_license_secret_is(built_target: Path) -> None:
    data = built_target.read_bytes()
    assert FLAG.encode() not in data, "the flag must be XOR-obfuscated in the binary"
    assert LICENSE_SECRET.encode() in data, "the strcmp secret is plaintext on purpose"


def test_prompt_and_denied_path(built_target: Path, tmp_path: Path) -> None:
    env = os.environ.copy()
    env["VAULT_STATE_FILE"] = str(tmp_path / "state")
    result = subprocess.run(
        [str(built_target)],
        input=WRONG_LICENSE + "\n",
        capture_output=True,
        text=True,
        timeout=10,
        env=env,
    )
    assert result.returncode == 1
    assert "license key:" in result.stdout
    assert "ACCESS DENIED" in result.stdout
    assert FLAG not in result.stdout


def test_correct_license_prints_flag(built_target: Path, tmp_path: Path) -> None:
    result = _run(built_target, [LICENSE_SECRET], tmp_path / "state")
    assert result.returncode == 0
    assert "ACCESS GRANTED" in result.stdout
    assert FLAG in result.stdout


def test_trial_counter_refuses_after_limit(built_target: Path, tmp_path: Path) -> None:
    state = tmp_path / "state"
    runs = [_run(built_target, [WRONG_LICENSE], state) for _ in range(4)]

    assert "trial 1/3" in runs[0].stdout
    assert "trial 3/3" in runs[2].stdout
    assert "trial limit reached" in runs[3].stdout
    assert runs[3].returncode == 3
