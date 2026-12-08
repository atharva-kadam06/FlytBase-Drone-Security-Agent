"""End-to-end processing pipeline for drone security scenarios."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.database import DEFAULT_DB_PATH, SecurityDatabase
from src.entities import track_entities
from src.ingestion import Scenario, load_scenario, load_scenarios
from src.security_rules import evaluate_rules


def load_property_config(config_path: str | Path) -> dict[str, Any]:
    """Load the site's rule configuration from a JSON file."""
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Property configuration not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        config = json.load(file)

    if not isinstance(config, dict):
        raise ValueError("Property configuration must be a JSON object.")

    if "business_hours" not in config:
        raise ValueError("Property configuration is missing 'business_hours'.")

    return config


def process_scenario(
    scenario: Scenario,
    config: dict[str, Any],
    database: SecurityDatabase,
) -> dict[str, Any]:
    """Run entity tracking and security rules, then persist the results."""
    tracks = track_entities(scenario)
    alerts = evaluate_rules(scenario, tracks, config)
    stored = database.save_analysis(scenario, tracks, alerts)

    return {
        "scenario_id": scenario.scenario_id,
        "title": scenario.title,
        "entity_count": len(tracks),
        "alert_count": len(alerts),
        "alerts": [
            {
                "rule_id": alert.rule_id,
                "severity": alert.severity,
                "title": alert.title,
                "timestamp": alert.timestamp.isoformat(),
                "frame_id": alert.frame_id,
                "zone": alert.zone,
                "entity_id": alert.entity_id,
                "evidence": alert.evidence,
                "recommended_action": alert.recommended_action,
            }
            for alert in alerts
        ],
        "storage": stored,
    }


def run_pipeline(
    scenario_directory: str | Path,
    db_path: str | Path = DEFAULT_DB_PATH,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Process every scenario JSON file in a directory and persist results.

    The expected/ground-truth section is excluded by ``load_scenario`` and is
    never read by this pipeline.
    """
    scenario_folder = Path(scenario_directory)
    if config_path is None:
        config_path = scenario_folder / "property_config.json"

    config = load_property_config(config_path)
    scenarios = load_scenarios(scenario_folder)

    results = []
    with SecurityDatabase(db_path) as database:
        for scenario in scenarios:
            results.append(process_scenario(scenario, config, database))

    return {
        "scenario_count": len(results),
        "total_entities": sum(item["entity_count"] for item in results),
        "total_alerts": sum(item["alert_count"] for item in results),
        "scenarios": results,
        "database_path": str(db_path),
    }


def process_single_scenario(
    scenario_path: str | Path,
    config_path: str | Path,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Convenience entry point for processing one scenario JSON file."""
    scenario = load_scenario(scenario_path)
    config = load_property_config(config_path)

    with SecurityDatabase(db_path) as database:
        return process_scenario(scenario, config, database)
