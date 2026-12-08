"""Tests for SQLite persistence."""

import json
from datetime import datetime
from pathlib import Path

from src.database import SecurityDatabase
from src.entities import EntityObservation, EntityTrack
from src.ingestion import Scenario
from src.security_rules import SecurityAlert


def make_scenario() -> Scenario:
    return Scenario.model_validate(
        {
            "scenario_id": "TEST-01",
            "title": "Database test scenario",
            "property_id": "site-test",
            "purpose": "Test persistence",
            "frames": [
                {
                    "frame_id": 1,
                    "timestamp": "2026-12-08T21:00:00",
                    "description": "A blue Ford F150 enters the main gate.",
                    "telemetry": {
                        "zone": "main_gate",
                        "lat": 40.0,
                        "lon": -100.0,
                        "battery_pct": 85,
                    },
                    "video_confidence": 0.98,
                },
                {
                    "frame_id": 2,
                    "timestamp": "2026-12-08T21:01:00",
                    "description": "The person in a dark hoodie touches the gate lock.",
                    "telemetry": {"zone": "main_gate"},
                },
            ],
        }
    )


def make_track() -> EntityTrack:
    timestamp = datetime.fromisoformat("2026-12-08T21:01:00")
    observation = EntityObservation(
        entity_id="TEST-01:person:dark_hoodie",
        entity_type="person",
        label="Person in dark hoodie",
        frame_id=2,
        timestamp=timestamp,
        zone="main_gate",
        evidence="The person in a dark hoodie touches the gate lock.",
    )
    return EntityTrack(
        entity_id="TEST-01:person:dark_hoodie",
        entity_type="person",
        label="Person in dark hoodie",
        first_seen=timestamp,
        last_seen=timestamp,
        frame_ids=[2],
        zones=["main_gate"],
        observations=[observation],
    )


def make_alert() -> SecurityAlert:
    return SecurityAlert(
        rule_id="R-TAMPER",
        severity="critical",
        title="Possible gate or perimeter tampering",
        timestamp=datetime.fromisoformat("2026-12-08T21:01:00"),
        frame_id=2,
        zone="main_gate",
        entity_id=None,
        evidence="The person in a dark hoodie touches the gate lock.",
        recommended_action="Dispatch a guard and review the footage.",
    )


def test_database_initializes_all_tables(tmp_path: Path):
    database = SecurityDatabase(tmp_path / "test.db")
    with database._connect() as connection:
        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert {
        "scenarios",
        "frames",
        "entities",
        "entity_observations",
        "alerts",
    }.issubset(tables)


def test_save_scenario_and_frames(tmp_path: Path):
    database = SecurityDatabase(tmp_path / "test.db")
    scenario = make_scenario()
    database.save_scenario(scenario)

    with database._connect() as connection:
        scenario_row = connection.execute(
            "SELECT * FROM scenarios WHERE scenario_id = ?",
            (scenario.scenario_id,),
        ).fetchone()
        frames = connection.execute(
            "SELECT * FROM frames WHERE scenario_id = ? ORDER BY frame_id",
            (scenario.scenario_id,),
        ).fetchall()

    assert scenario_row["title"] == "Database test scenario"
    assert len(frames) == 2
    assert frames[0]["zone"] == "main_gate"
    telemetry = json.loads(frames[0]["telemetry_json"])
    assert telemetry["battery_pct"] == 85


def test_save_tracks_and_entity_history(tmp_path: Path):
    database = SecurityDatabase(tmp_path / "test.db")
    database.save_scenario(make_scenario())
    track = make_track()

    inserted = database.save_entity_tracks("TEST-01", [track])
    history = database.get_entity_history(track.entity_id)

    assert inserted == 1
    assert len(history) == 1
    assert history[0]["zone"] == "main_gate"
    assert history[0]["frame_id"] == 2


def test_save_alerts_and_filter_by_severity(tmp_path: Path):
    database = SecurityDatabase(tmp_path / "test.db")
    database.save_scenario(make_scenario())
    alert = make_alert()

    assert database.save_alerts("TEST-01", [alert]) == 1
    assert len(database.get_alerts("TEST-01")) == 1
    assert len(database.get_alerts("TEST-01", severity="CRITICAL")) == 1
    assert database.get_alerts("TEST-01", severity="low") == []


def test_zone_retrieval_returns_frames_and_alerts(tmp_path: Path):
    database = SecurityDatabase(tmp_path / "test.db")
    database.save_scenario(make_scenario())
    database.save_alerts("TEST-01", [make_alert()])

    records = database.get_events_by_zone("TEST-01", "main_gate")

    assert len(records) == 3
    assert {record["record_type"] for record in records} == {"frame", "alert"}


def test_duplicate_saves_do_not_duplicate_observations_or_alerts(tmp_path: Path):
    database = SecurityDatabase(tmp_path / "test.db")
    database.save_scenario(make_scenario())
    track = make_track()
    alert = make_alert()

    assert database.save_entity_tracks("TEST-01", [track]) == 1
    assert database.save_entity_tracks("TEST-01", [track]) == 0
    assert database.save_alerts("TEST-01", [alert]) == 1
    assert database.save_alerts("TEST-01", [alert]) == 0
    assert len(database.get_entity_history(track.entity_id)) == 1
    assert len(database.get_alerts("TEST-01")) == 1


def test_data_persists_after_reopening_database(tmp_path: Path):
    db_path = tmp_path / "persistent.db"
    first = SecurityDatabase(db_path)
    first.save_scenario(make_scenario())
    first.save_alerts("TEST-01", [make_alert()])
    first.close()

    reopened = SecurityDatabase(db_path)
    assert len(reopened.get_alerts("TEST-01")) == 1


def test_save_analysis_persists_all_components(tmp_path: Path):
    database = SecurityDatabase(tmp_path / "analysis.db")
    result = database.save_analysis(
        make_scenario(), [make_track()], [make_alert()]
    )

    assert result == {
        "frames": 2,
        "entities": 1,
        "observations_inserted": 1,
        "alerts_inserted": 1,
    }


def test_parameterized_zone_query_handles_input_as_data(tmp_path: Path):
    database = SecurityDatabase(tmp_path / "safe.db")
    database.save_scenario(make_scenario())

    records = database.get_events_by_zone(
        "TEST-01", "main_gate' OR 1=1 --"
    )
    assert records == []
