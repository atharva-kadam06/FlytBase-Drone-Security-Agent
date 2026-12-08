"""Integration tests for the end-to-end processing pipeline."""

import json
from pathlib import Path

from src.database import SecurityDatabase
from src.pipeline import (
    load_property_config,
    process_scenario,
    run_pipeline,
)
from src.ingestion import Scenario


def write_config(path: Path) -> None:
    config = {
        "property_id": "site-test",
        "business_hours": {"open": "07:00", "close": "19:00"},
        "known_vehicles": ["Silver Toyota Camry", "Black Ford Explorer"],
    }
    path.write_text(json.dumps(config), encoding="utf-8")


def make_scenario() -> Scenario:
    return Scenario.model_validate(
        {
            "scenario_id": "PIPE-01",
            "title": "Pipeline integration test",
            "property_id": "site-test",
            "frames": [
                {
                    "frame_id": 1,
                    "timestamp": "2026-12-08T23:58:00",
                    "description": "A person in a dark hoodie appears outside the gate.",
                    "telemetry": {"zone": "main_gate"},
                },
                {
                    "frame_id": 2,
                    "timestamp": "2026-12-08T23:59:00",
                    "description": "The person in a dark hoodie is still standing and looking at the camera.",
                    "telemetry": {"zone": "main_gate"},
                },
                {
                    "frame_id": 3,
                    "timestamp": "2026-12-09T00:00:00",
                    "description": "The person in a dark hoodie tries the gate handle.",
                    "telemetry": {"zone": "main_gate"},
                },
            ],
        }
    )


def test_load_property_config(tmp_path: Path):
    config_path = tmp_path / "property_config.json"
    write_config(config_path)

    config = load_property_config(config_path)

    assert config["business_hours"]["open"] == "07:00"


def test_process_scenario_tracks_entities_and_persists_alerts(tmp_path: Path):
    database = SecurityDatabase(tmp_path / "pipeline.db")
    scenario = make_scenario()
    config = {
        "business_hours": {"open": "07:00", "close": "19:00"},
        "known_vehicles": [],
    }

    result = process_scenario(scenario, config, database)

    assert result["scenario_id"] == "PIPE-01"
    assert result["entity_count"] == 1
    assert result["alert_count"] == 2
    assert {alert["rule_id"] for alert in result["alerts"]} == {
        "R-LOITER",
        "R-TAMPER",
    }
    assert len(database.get_alerts("PIPE-01")) == 2
    assert len(database.get_entity_history("PIPE-01:person:dark_hoodie")) == 3


def test_run_pipeline_processes_scenario_files_and_excludes_expected(tmp_path: Path):
    scenario_dir = tmp_path / "scenarios"
    scenario_dir.mkdir()
    config_path = scenario_dir / "property_config.json"
    write_config(config_path)

    scenario_data = {
        "scenario_id": "PIPE-02",
        "title": "Directory pipeline test",
        "property_id": "site-test",
        "frames": [
            {
                "frame_id": 1,
                "timestamp": "2026-12-08T12:00:00",
                "description": "A stray dog walks through the parking lot.",
                "telemetry": {"zone": "parking_lot"},
            }
        ],
        "expected": {"secret_test_truth": "must_not_be_loaded"},
    }
    (scenario_dir / "scenario.json").write_text(
        json.dumps(scenario_data), encoding="utf-8"
    )

    db_path = tmp_path / "results.db"
    result = run_pipeline(scenario_dir, db_path=db_path)

    assert result["scenario_count"] == 1
    assert result["total_entities"] == 1
    assert result["total_alerts"] == 0

    database = SecurityDatabase(db_path)
    with database._connect() as connection:
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(scenarios)")
        }
        assert "expected" not in columns
        stored = connection.execute(
            "SELECT COUNT(*) AS count FROM frames"
        ).fetchone()["count"]
    assert stored == 1


def test_run_pipeline_requires_property_config(tmp_path: Path):
    scenario_dir = tmp_path / "scenarios"
    scenario_dir.mkdir()

    try:
        run_pipeline(scenario_dir, db_path=tmp_path / "results.db")
    except FileNotFoundError as error:
        assert "Property configuration" in str(error)
    else:
        raise AssertionError("Expected missing property config to fail")
