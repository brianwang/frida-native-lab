"""Command line entry point for the lab runner."""

from __future__ import annotations

import argparse
from pathlib import Path

from .demo import run_demo
from .scenarios import SCENARIOS


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m flab",
        description="Run the frida-native-lab scenarios against target/build/vault.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    demo = subcommands.add_parser(
        "demo",
        help="build the target, run every scenario, and write report.md",
    )
    demo.add_argument(
        "--report",
        type=Path,
        default=None,
        help="report path (default: report.md in the repository root)",
    )
    demo.add_argument(
        "--scenario",
        action="append",
        default=[],
        metavar="KEY",
        help="run only this scenario (repeatable)",
    )

    subcommands.add_parser("list", help="list the available scenarios")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "list":
        for scenario in SCENARIOS:
            print(f"{scenario.key:<16} {scenario.title}")
            print(f"{'':<16} expected: {scenario.expected}")
            print(f"{'':<16} hooks: {', '.join(scenario.hooks) or '(none)'}")
        return 0

    if args.command == "demo":
        return run_demo(report_path=args.report, selected_keys=args.scenario)

    return 2
