"""Scenario definitions and checks for the lab demo."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .runner import FLAG, LICENSE_SECRET, RunResult, run_target, run_under_strace

WRONG_LICENSE = "wrong-license"
TRIAL_LIMIT = 3

CheckFn = Callable[[list[RunResult], RunResult | None], tuple[bool, str]]


@dataclass(frozen=True)
class Scenario:
    key: str
    title: str
    expected: str
    hooks: tuple[str, ...]
    argv: tuple[str, ...]
    runs: int
    check: CheckFn
    control_under_strace: bool = False


@dataclass
class Outcome:
    scenario: Scenario
    passed: bool
    detail: str
    runs: list[RunResult]
    control: RunResult | None = None


def _check_trace_strcmp(
    runs: list[RunResult], control: RunResult | None
) -> tuple[bool, str]:
    output = runs[0].output
    lines = [line for line in output.splitlines() if "FLAB strcmp" in line]
    leaked = any(
        WRONG_LICENSE in line and LICENSE_SECRET in line for line in lines
    )
    denied = "ACCESS DENIED" in output
    if leaked and denied:
        return (
            True,
            f"{len(lines)} strcmp call(s) traced; both operands logged and the "
            "compiled-in secret is visible; the target still denied access.",
        )
    return (
        False,
        "expected a FLAB strcmp line containing both the supplied key and the "
        f"compiled-in secret, plus ACCESS DENIED; saw {len(lines)} strcmp line(s).",
    )


def _check_license_bypass(
    runs: list[RunResult], control: RunResult | None
) -> tuple[bool, str]:
    output = runs[0].output
    patched = "FLAB license_patch" in output and "forced=1" in output
    granted = "ACCESS GRANTED" in output
    flag_seen = FLAG in output
    if patched and granted and flag_seen:
        return (
            True,
            "check_license returned false but onLeave forced 1; the target "
            "printed ACCESS GRANTED and the flag.",
        )
    return (
        False,
        "expected the check_license hook marker, ACCESS GRANTED, and the flag "
        f"(patched={patched}, granted={granted}, flag={flag_seen}).",
    )


def _check_antidebug_bypass(
    runs: list[RunResult], control: RunResult | None
) -> tuple[bool, str]:
    output = runs[0].output
    patched = "FLAB antidebug_patch" in output
    went_past = "debugger/tracer detected" not in output and "ACCESS DENIED" in output

    if control is None:
        ok = patched and went_past
        return (
            ok,
            "strace is not installed, so the un-hooked control was skipped; "
            f"hook marker={patched}, reached license check={went_past}.",
        )

    control_refused = "debugger/tracer detected" in control.output
    ok = control_refused and patched and went_past
    return (
        ok,
        "the un-hooked run under strace was refused by check_debugger; with "
        f"the hook loaded the target reached the license check "
        f"(control_refused={control_refused}, patched={patched}, "
        f"went_past={went_past}).",
    )


def _check_dump_flag(
    runs: list[RunResult], control: RunResult | None
) -> tuple[bool, str]:
    output = runs[0].output
    ok = ("FLAB flag " + FLAG) in output
    if ok:
        return (
            True,
            "decrypt_flag() was called in-process while the target was paused; "
            "the XOR blob was decoded to the plaintext flag.",
        )
    return False, "expected dump_flag.js to log the plaintext flag."


def _check_trial_limit(
    runs: list[RunResult], control: RunResult | None
) -> tuple[bool, str]:
    if len(runs) < TRIAL_LIMIT + 1:
        return False, "the trial scenario needs four runs."

    outputs = [run.output for run in runs]
    allowed = [
        f"trial {index}/{TRIAL_LIMIT}" in outputs[index - 1]
        for index in range(1, TRIAL_LIMIT + 1)
    ]
    denied = [
        "ACCESS DENIED" in outputs[index - 1]
        for index in range(1, TRIAL_LIMIT + 1)
    ]
    limited = "trial limit reached" in outputs[TRIAL_LIMIT]
    if all(allowed) and all(denied) and limited:
        return (
            True,
            f"runs 1-{TRIAL_LIMIT} were allowed and run {TRIAL_LIMIT + 1} was "
            "refused by the temp-file counter.",
        )
    return (
        False,
        "expected trial 1/3, 2/3 and 3/3, then 'trial limit reached' on run 4 "
        f"(allowed={allowed}, denied={denied}, limited={limited}).",
    )


SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        key="trace_strcmp",
        title="Trace strcmp",
        expected="both operands logged; the license secret leaks",
        hooks=("trace_strcmp.js",),
        argv=(WRONG_LICENSE,),
        runs=1,
        check=_check_trace_strcmp,
    ),
    Scenario(
        key="license_bypass",
        title="Patch the license check",
        expected="check_license forced to true; flag printed",
        hooks=("bypass_antidebug.js", "bypass_license.js"),
        argv=(WRONG_LICENSE,),
        runs=1,
        check=_check_license_bypass,
    ),
    Scenario(
        key="antidebug_bypass",
        title="Bypass anti-debug",
        expected="un-hooked run refused; hooked run reaches the license check",
        hooks=("bypass_antidebug.js",),
        argv=(WRONG_LICENSE,),
        runs=1,
        check=_check_antidebug_bypass,
        control_under_strace=True,
    ),
    Scenario(
        key="dump_flag",
        title="Dump the obfuscated flag",
        expected="decrypt_flag called in-process; plaintext recovered",
        hooks=("dump_flag.js",),
        argv=(WRONG_LICENSE,),
        runs=1,
        check=_check_dump_flag,
    ),
    Scenario(
        key="trial_limit",
        title="Exhaust the trial counter",
        expected="runs 1-3 allowed, run 4 refused",
        hooks=("bypass_antidebug.js",),
        argv=(WRONG_LICENSE,),
        runs=TRIAL_LIMIT + 1,
        check=_check_trial_limit,
    ),
)

SCENARIO_BY_KEY = {scenario.key: scenario for scenario in SCENARIOS}


def execute_scenario(scenario: Scenario, workdir: Path) -> Outcome:
    workdir.mkdir(parents=True, exist_ok=True)
    state_file = workdir / f"{scenario.key}.state"
    if state_file.exists():
        state_file.unlink()

    control = None
    if scenario.control_under_strace:
        control_state = workdir / f"{scenario.key}.control.state"
        if control_state.exists():
            control_state.unlink()
        control = run_under_strace(
            argv=scenario.argv, state_file=control_state
        )

    runs = [
        run_target(hooks=scenario.hooks, argv=scenario.argv, state_file=state_file)
        for _ in range(scenario.runs)
    ]
    passed, detail = scenario.check(runs, control)
    return Outcome(
        scenario=scenario, passed=passed, detail=detail, runs=runs, control=control
    )
