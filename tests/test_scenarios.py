from __future__ import annotations

from pathlib import Path

import pytest

from flab.scenarios import SCENARIOS, Scenario, execute_scenario


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[item.key for item in SCENARIOS])
def test_scenario_outcome(
    scenario: Scenario,
    built_target: Path,
    require_frida: str,
    tmp_path: Path,
) -> None:
    outcome = execute_scenario(scenario, tmp_path / scenario.key)
    captured = "\n\n".join(run.output for run in outcome.runs)
    assert outcome.passed, (
        f"{scenario.key}: {outcome.detail}\n\n--- Frida output ---\n{captured}"
    )
