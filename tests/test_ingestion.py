
import json
from pathlib import Path

import pytest

from src.ingestion import load_scenario, load_scenarios


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIO_DIR = PROJECT_ROOT / "scenario_inputs"


def test_load_s03_scenario():
    scenario = load_scenario(
        SCENARIO_DIR / "S03_midnight_loitering.json"
    )

    assert scenario.scenario_id == "S03"
    assert len(scenario.frames) == 7
    assert scenario.frames[0].frame_id == 1


def test_load_s18_scenario():
    scenario = load_scenario(
        SCENARIO_DIR / "S18_HERO_full_day.json"
    )

    assert scenario.scenario_id == "S18"
    assert len(scenario.frames) == 23


def test_expected_field_is_not_loaded(tmp_path):
    data = {
        "scenario_id": "TEST-01",
        "title": "Test scenario",
        "expected": {
            "alerts_must_fire": ["R-TAMPER"]
        },
        "frames": [
            {
                "frame_id": 1,
                "timestamp": "2026-12-08T00:00:00",
                "description": "Main gate is closed."
            }
        ]
    }

    test_file = tmp_path / "test_scenario.json"
    test_file.write_text(json.dumps(data), encoding="utf-8")

    scenario = load_scenario(test_file)

    assert not hasattr(scenario, "expected")
    assert scenario.scenario_id == "TEST-01"


def test_invalid_json_file_extension(tmp_path):
    file_path = tmp_path / "scenario.txt"
    file_path.write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError):
        load_scenario(file_path)


def test_load_all_scenarios():
    scenarios = load_scenarios(SCENARIO_DIR)

    assert len(scenarios) == 2
    assert {scenario.scenario_id for scenario in scenarios} == {
        "S03", "S18"
    }
