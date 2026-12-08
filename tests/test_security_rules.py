
import json
from pathlib import Path

from src.ingestion import load_scenario
from src.entities import track_entities
from src.security_rules import evaluate_rules


ROOT = Path(__file__).resolve().parents[1]
SCENARIO_DIR = ROOT / "scenario_inputs"

with (SCENARIO_DIR / "property_config.json").open(
    "r", encoding="utf-8"
) as file:
    PROPERTY_CONFIG = json.load(file)


def run_scenario(filename):
    scenario = load_scenario(SCENARIO_DIR / filename)
    tracks = track_entities(scenario)

    alerts = evaluate_rules(
        scenario,
        tracks,
        PROPERTY_CONFIG,
    )

    return scenario, alerts


def test_s03_loiter_alert():
    _, alerts = run_scenario("S03_midnight_loitering.json")

    loiter = [a for a in alerts if a.rule_id == "R-LOITER"]

    assert len(loiter) == 1
    assert loiter[0].severity == "high"
    assert loiter[0].frame_id == 3


def test_s03_tamper_alert():
    _, alerts = run_scenario("S03_midnight_loitering.json")

    tamper = [a for a in alerts if a.rule_id == "R-TAMPER"]

    assert len(tamper) == 1
    assert tamper[0].severity == "critical"
    assert tamper[0].frame_id == 5


def test_s03_does_not_alert_before_loiter_threshold():
    _, alerts = run_scenario("S03_midnight_loitering.json")

    loiter = [a for a in alerts if a.rule_id == "R-LOITER"]

    assert all(a.frame_id != 2 for a in loiter)


def test_s18_loiter_alert():
    _, alerts = run_scenario("S18_HERO_full_day.json")

    loiter = [a for a in alerts if a.rule_id == "R-LOITER"]

    assert len(loiter) == 1
    assert loiter[0].severity == "high"
    assert loiter[0].frame_id == 21


def test_s18_tamper_alert():
    _, alerts = run_scenario("S18_HERO_full_day.json")

    tamper = [a for a in alerts if a.rule_id == "R-TAMPER"]

    assert len(tamper) == 1
    assert tamper[0].severity == "critical"
    assert tamper[0].frame_id == 22


def test_s18_repeat_vehicle_alert():
    _, alerts = run_scenario("S18_HERO_full_day.json")

    repeat = [
        a for a in alerts
        if a.rule_id == "R-REPEAT-VEHICLE"
    ]

    assert len(repeat) == 1
    assert repeat[0].severity == "low"
    assert repeat[0].frame_id == 12


def test_known_guard_does_not_trigger_loiter():
    _, alerts = run_scenario("S18_HERO_full_day.json")

    loiter = [a for a in alerts if a.rule_id == "R-LOITER"]

    assert all(
        a.entity_id is None
        or "security_guard" not in a.entity_id
        for a in loiter
    )


def test_alerts_are_chronologically_sorted():
    _, alerts = run_scenario("S18_HERO_full_day.json")

    timestamps = [a.timestamp for a in alerts]

    assert timestamps == sorted(timestamps)
