"""The `python -m flab demo` command: build, run, assert, report."""

from __future__ import annotations

import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from .runner import (
    ROOT,
    TARGET,
    LabError,
    build_target,
    frida_cli,
    frida_version,
)
from .scenarios import SCENARIO_BY_KEY, SCENARIOS, Outcome, execute_scenario


def _plain_table(rows: list[list[str]], headers: list[str]) -> str:
    widths = [
        max(len(row[index]) for row in [headers, *rows])
        for index in range(len(headers))
    ]
    separator = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def render(row: list[str]) -> str:
        cells = [cell.ljust(width) for cell, width in zip(row, widths)]
        return "| " + " | ".join(cells) + " |"

    return "\n".join(
        [separator, render(headers), separator, *[render(row) for row in rows], separator]
    )


def _markdown_table(rows: list[list[str]], headers: list[str]) -> str:
    def escape(cell: str) -> str:
        return cell.replace("|", "\\|")

    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(escape(cell) for cell in row) + " |")
    return "\n".join(lines)


def _write_report(
    path: Path,
    outcomes: list[Outcome],
    version: str,
    started: datetime,
) -> None:
    passed = sum(1 for outcome in outcomes if outcome.passed)
    lines = [
        "# frida-native-lab scenario report",
        "",
        f"- Generated: {started.isoformat(timespec='seconds')}",
        "- Target: `target/build/vault`",
        f"- Frida: `{version}`",
        f"- Python: `{sys.version.split()[0]}`",
        f"- Result: **{passed}/{len(outcomes)} scenarios passed**",
        "",
        _markdown_table(
            [
                [
                    outcome.scenario.key,
                    outcome.scenario.expected,
                    "PASS" if outcome.passed else "FAIL",
                ]
                for outcome in outcomes
            ],
            ["Scenario", "Expected", "Result"],
        ),
        "",
        "## Details",
        "",
    ]

    for index, outcome in enumerate(outcomes, 1):
        scenario = outcome.scenario
        status = "PASS" if outcome.passed else "FAIL"
        lines.extend(
            [
                f"### {index}. {scenario.key} — {status}",
                "",
                f"**Expected:** {scenario.expected}.",
                "",
                f"**Observed:** {outcome.detail}",
                "",
            ]
        )
        if outcome.control is not None:
            lines.extend(
                [
                    "Un-hooked control (under `strace`):",
                    "",
                    "```text",
                    outcome.control.output.rstrip(),
                    "```",
                    "",
                ]
            )
        lines.append("Frida run output:")
        lines.append("")
        lines.append("```text")
        for run in outcome.runs:
            lines.append(run.output.rstrip())
            lines.append("")
        if not outcome.runs:
            lines.append("(no output: scenario did not run)")
            lines.append("")
        lines.append("```")
        lines.append("")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def run_demo(
    report_path: Path | None = None,
    selected_keys: list[str] | None = None,
) -> int:
    selected_keys = selected_keys or []
    unknown = sorted(set(selected_keys) - set(SCENARIO_BY_KEY))
    if unknown:
        print(f"unknown scenario(s): {', '.join(unknown)}", file=sys.stderr)
        print("available: " + ", ".join(SCENARIO_BY_KEY), file=sys.stderr)
        return 2
    scenarios = (
        [SCENARIO_BY_KEY[key] for key in selected_keys]
        if selected_keys
        else list(SCENARIOS)
    )

    cli = frida_cli()
    if cli is None:
        print("frida CLI not found.", file=sys.stderr)
        print(
            "Create a virtualenv and install the requirements first:\n"
            "  python3 -m venv .venv\n"
            "  . .venv/bin/activate\n"
            "  pip install -r requirements.txt",
            file=sys.stderr,
        )
        return 2

    version = frida_version(cli)
    print("frida-native-lab demo")
    print(f"  target : {TARGET.relative_to(ROOT)}")
    print(f"  frida  : {version}")
    print(f"  python : {sys.version.split()[0]}")
    print()

    try:
        build_output = build_target()
    except LabError as error:
        print(f"build failed: {error}", file=sys.stderr)
        return 2
    if build_output:
        print(f"build  : {build_output.replace(chr(10), ' | ')}")
        print()

    started = datetime.now(timezone.utc)
    outcomes: list[Outcome] = []
    table_rows: list[list[str]] = []

    with tempfile.TemporaryDirectory(prefix="flab-") as temporary:
        workdir = Path(temporary)
        for index, scenario in enumerate(scenarios, 1):
            started_run = time.monotonic()
            try:
                outcome = execute_scenario(scenario, workdir / scenario.key)
            except LabError as error:
                outcome = Outcome(
                    scenario=scenario,
                    passed=False,
                    detail=f"execution error: {error}",
                    runs=[],
                )
            elapsed = time.monotonic() - started_run
            outcomes.append(outcome)
            status = "PASS" if outcome.passed else "FAIL"
            table_rows.append(
                [scenario.key, scenario.expected, status]
            )
            print(
                f"[{index}/{len(scenarios)}] {scenario.key:<16} {status:<4} "
                f"({elapsed:.2f}s) {outcome.detail}"
            )

    print()
    print(_plain_table(table_rows, ["Scenario", "Expected", "Result"]))

    passed = sum(1 for outcome in outcomes if outcome.passed)
    report = (report_path or (ROOT / "report.md")).resolve()
    try:
        _write_report(report, outcomes, version, started)
    except OSError as error:
        print(f"could not write report to {report}: {error}", file=sys.stderr)
        return 2

    print()
    print(f"{passed}/{len(outcomes)} scenarios passed.")
    try:
        shown = report.relative_to(ROOT)
    except ValueError:
        shown = report
    print(f"report written to {shown}")

    return 0 if passed == len(outcomes) else 1
