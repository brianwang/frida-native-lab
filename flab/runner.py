"""Process plumbing for the lab: build the target and drive Frida runs."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target" / "build" / "vault"
HOOKS_DIR = ROOT / "hooks"

# Public lab values. They are not secrets; they are the things the exercises
# are supposed to reveal.
FLAG = "flag{frida_native_lab_x0r_1s_n0t_crypt0}"
LICENSE_SECRET = "s3cr3t-license-2026"

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class LabError(RuntimeError):
    """A build, Frida, or scenario execution failed."""


def strip_ansi(text: str) -> str:
    return _ANSI.sub("", text)


def frida_cli() -> str | None:
    """Return the frida CLI next to the active interpreter, or on PATH."""
    override = os.environ.get("FLAB_FRIDA")
    if override:
        return override if Path(override).is_file() else None

    sibling = Path(sys.executable).with_name("frida")
    if sibling.is_file() and os.access(sibling, os.X_OK):
        return str(sibling)

    return shutil.which("frida")


def frida_version(cli: str) -> str:
    try:
        result = subprocess.run(
            [cli, "--version"], capture_output=True, text=True, timeout=10
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return strip_ansi(result.stdout or result.stderr).strip() or "unknown"


def build_target() -> str:
    """Run `make -C target`; return its output. Raises LabError on failure."""
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    try:
        result = subprocess.run(
            ["make", "-C", str(ROOT / "target")],
            capture_output=True,
            text=True,
            timeout=180,
            env=env,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise LabError(f"could not run make: {error}") from error

    output = strip_ansi((result.stdout or "") + (result.stderr or "")).strip()
    if result.returncode != 0:
        raise LabError("make failed:\n" + output)
    if not TARGET.is_file():
        raise LabError(f"make succeeded but {TARGET} is missing")
    return output


@dataclass(frozen=True)
class RunResult:
    argv: tuple[str, ...]
    hooks: tuple[str, ...]
    output: str
    returncode: int
    command: tuple[str, ...]


def _run_env(state_file: Path | None) -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    if state_file is not None:
        env["VAULT_STATE_FILE"] = str(state_file)
    return env


def run_target(
    *,
    hooks: tuple[str, ...] = (),
    argv: tuple[str, ...] = (),
    state_file: Path | None = None,
    stdin_text: str | None = None,
    timeout: float = 30.0,
    settle: float = 2.0,
) -> RunResult:
    """Spawn the target under Frida, load hooks, and capture combined output.

    ``settle`` maps to frida's ``-t``: console.log messages emitted just before
    the target exits are delivered after the process is gone, and without a
    short grace period the CLI can exit before flushing them.
    """
    cli = frida_cli()
    if cli is None:
        raise LabError(
            "Frida CLI not found. Create a venv, install requirements.txt, and "
            "activate it (or set FLAB_FRIDA=/path/to/frida)."
        )

    command = [cli, "-f", str(TARGET), "-q", "--exit-on-error", "-t", str(settle)]
    for hook in hooks:
        path = HOOKS_DIR / hook
        if not path.is_file():
            raise LabError(f"hook not found: {path}")
        command.extend(["-l", str(path)])
    if argv:
        command.append("--")
        command.extend(argv)

    try:
        result = subprocess.run(
            command,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_run_env(state_file),
        )
    except subprocess.TimeoutExpired as error:
        raise LabError(
            f"Frida run timed out after {timeout:g}s: {' '.join(command)}"
        ) from error
    except OSError as error:
        raise LabError(f"could not start Frida: {error}") from error

    output = strip_ansi((result.stdout or "") + (result.stderr or ""))
    return RunResult(tuple(argv), tuple(hooks), output, result.returncode, tuple(command))


def run_under_strace(
    *,
    argv: tuple[str, ...] = (),
    state_file: Path | None = None,
    timeout: float = 30.0,
) -> RunResult | None:
    """Run the target under strace, or return None when strace is absent.

    Frida 17 detaches its own ptrace tracer before executing the target's
    entry point, so the target cannot see Frida through TracerPid. This
    un-hooked control proves that the anti-debug check does fire under a real
    tracer.
    """
    strace = shutil.which("strace")
    if strace is None:
        return None

    command = [strace, "-f", "-o", os.devnull, str(TARGET), *argv]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_run_env(state_file),
        )
    except subprocess.TimeoutExpired as error:
        raise LabError(f"strace control timed out after {timeout:g}s") from error
    except OSError as error:
        raise LabError(f"could not start strace: {error}") from error

    output = strip_ansi((result.stdout or "") + (result.stderr or ""))
    return RunResult(tuple(argv), (), output, result.returncode, tuple(command))
