"""SQLite persistence for the FlytBase Drone Security Agent."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, is_dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable

from src.entities import EntityTrack
from src.ingestion import Scenario
from src.security_rules import SecurityAlert


DEFAULT_DB_PATH = Path("data") / "security_events.db"


def _timestamp(value: datetime | str) -> str:
    """Return a consistent ISO-8601 representation for SQLite storage."""
    return value.isoformat() if isinstance(value, datetime) else str(value)


def _json_value(value):
    """Convert common model values into JSON-serializable values."""
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if is_dataclass(value):
        return asdict(value)
    raise TypeError(f"Unsupported value for JSON serialization: {type(value)!r}")


class SecurityDatabase:
    """Small repository around a SQLite database.

    The database path is configurable. The default database is local and should
    remain ignored by Git (for example, via the project's *.db gitignore rule).
    """

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH):
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._database_target = str(db_path)
        self.initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._database_target)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def initialize(self) -> None:
        """Create all tables and indexes if they do not already exist."""
        schema = """
        CREATE TABLE IF NOT EXISTS scenarios (
            scenario_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            property_id TEXT,
            purpose TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS frames (
            scenario_id TEXT NOT NULL,
            frame_id INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            zone TEXT,
            description TEXT NOT NULL,
            telemetry_json TEXT,
            video_confidence REAL,
            clock TEXT,
            PRIMARY KEY (scenario_id, frame_id),
            FOREIGN KEY (scenario_id) REFERENCES scenarios(scenario_id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS entities (
            entity_id TEXT PRIMARY KEY,
            scenario_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            label TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            FOREIGN KEY (scenario_id) REFERENCES scenarios(scenario_id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS entity_observations (
            entity_id TEXT NOT NULL,
            scenario_id TEXT NOT NULL,
            frame_id INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            zone TEXT,
            evidence TEXT NOT NULL,
            PRIMARY KEY (entity_id, scenario_id, frame_id),
            FOREIGN KEY (entity_id) REFERENCES entities(entity_id)
                ON DELETE CASCADE,
            FOREIGN KEY (scenario_id, frame_id)
                REFERENCES frames(scenario_id, frame_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            scenario_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            frame_id INTEGER NOT NULL,
            zone TEXT,
            entity_id TEXT NOT NULL DEFAULT '',
            evidence TEXT NOT NULL,
            recommended_action TEXT NOT NULL,
            UNIQUE (scenario_id, rule_id, frame_id, entity_id, title),
            FOREIGN KEY (scenario_id, frame_id)
                REFERENCES frames(scenario_id, frame_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_frames_zone
            ON frames(scenario_id, zone);
        CREATE INDEX IF NOT EXISTS idx_alerts_scenario_time
            ON alerts(scenario_id, timestamp);
        CREATE INDEX IF NOT EXISTS idx_alerts_severity
            ON alerts(scenario_id, severity);
        CREATE INDEX IF NOT EXISTS idx_observations_entity_time
            ON entity_observations(entity_id, timestamp);
        CREATE INDEX IF NOT EXISTS idx_observations_zone
            ON entity_observations(scenario_id, zone);
        """
        with self._connect() as connection:
            connection.executescript(schema)

    def save_scenario(self, scenario: Scenario) -> None:
        """Insert a scenario and its frames. Repeated saves are safe."""
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO scenarios (scenario_id, title, property_id, purpose)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(scenario_id) DO UPDATE SET
                    title = excluded.title,
                    property_id = excluded.property_id,
                    purpose = excluded.purpose
                """,
                (
                    scenario.scenario_id,
                    scenario.title,
                    scenario.property_id,
                    scenario.purpose,
                ),
            )
            for frame in scenario.frames:
                telemetry = (
                    frame.telemetry.model_dump(mode="json")
                    if frame.telemetry is not None
                    else None
                )
                connection.execute(
                    """
                    INSERT INTO frames (
                        scenario_id, frame_id, timestamp, zone, description,
                        telemetry_json, video_confidence, clock
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scenario_id, frame_id) DO UPDATE SET
                        timestamp = excluded.timestamp,
                        zone = excluded.zone,
                        description = excluded.description,
                        telemetry_json = excluded.telemetry_json,
                        video_confidence = excluded.video_confidence,
                        clock = excluded.clock
                    """,
                    (
                        scenario.scenario_id,
                        frame.frame_id,
                        _timestamp(frame.timestamp),
                        frame.telemetry.zone if frame.telemetry else None,
                        frame.description,
                        json.dumps(telemetry) if telemetry is not None else None,
                        frame.video_confidence,
                        frame.clock,
                    ),
                )

    def save_entity_tracks(
        self, scenario_id: str, tracks: Iterable[EntityTrack]
    ) -> int:
        """Insert or update entity tracks and their frame observations."""
        inserted = 0
        with self._connect() as connection:
            for track in tracks:
                connection.execute(
                    """
                    INSERT INTO entities (
                        entity_id, scenario_id, entity_type, label,
                        first_seen, last_seen
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(entity_id) DO UPDATE SET
                        scenario_id = excluded.scenario_id,
                        entity_type = excluded.entity_type,
                        label = excluded.label,
                        first_seen = excluded.first_seen,
                        last_seen = excluded.last_seen
                    """,
                    (
                        track.entity_id,
                        scenario_id,
                        track.entity_type,
                        track.label,
                        _timestamp(track.first_seen),
                        _timestamp(track.last_seen),
                    ),
                )
                for observation in track.observations:
                    cursor = connection.execute(
                        """
                        INSERT OR IGNORE INTO entity_observations (
                            entity_id, scenario_id, frame_id, timestamp, zone,
                            evidence
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            observation.entity_id,
                            scenario_id,
                            observation.frame_id,
                            _timestamp(observation.timestamp),
                            observation.zone,
                            observation.evidence,
                        ),
                    )
                    inserted += cursor.rowcount
        return inserted

    def save_alerts(
        self, scenario_id: str, alerts: Iterable[SecurityAlert]
    ) -> int:
        """Insert alerts idempotently and return the number newly inserted."""
        inserted = 0
        with self._connect() as connection:
            for alert in alerts:
                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO alerts (
                        scenario_id, rule_id, severity, title, timestamp,
                        frame_id, zone, entity_id, evidence, recommended_action
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scenario_id,
                        alert.rule_id,
                        alert.severity,
                        alert.title,
                        _timestamp(alert.timestamp),
                        alert.frame_id,
                        alert.zone,
                        alert.entity_id or "",
                        alert.evidence,
                        alert.recommended_action,
                    ),
                )
                inserted += cursor.rowcount
        return inserted

    def save_analysis(
        self,
        scenario: Scenario,
        tracks: Iterable[EntityTrack],
        alerts: Iterable[SecurityAlert],
    ) -> dict[str, int]:
        """Persist one complete analysis in dependency order."""
        tracks = list(tracks)
        alerts = list(alerts)
        self.save_scenario(scenario)
        observations_saved = self.save_entity_tracks(scenario.scenario_id, tracks)
        alerts_saved = self.save_alerts(scenario.scenario_id, alerts)
        return {
            "frames": len(scenario.frames),
            "entities": len(tracks),
            "observations_inserted": observations_saved,
            "alerts_inserted": alerts_saved,
        }

    def get_alerts(
        self, scenario_id: str, severity: str | None = None
    ) -> list[dict]:
        """Return alerts for a scenario, optionally filtered by severity."""
        query = "SELECT * FROM alerts WHERE scenario_id = ?"
        parameters: list[object] = [scenario_id]
        if severity is not None:
            query += " AND lower(severity) = lower(?)"
            parameters.append(severity)
        query += " ORDER BY timestamp, alert_id"
        with self._connect() as connection:
            return [dict(row) for row in connection.execute(query, parameters)]

    def get_events_by_zone(self, scenario_id: str, zone: str) -> list[dict]:
        """Return frames and alerts associated with a zone."""
        with self._connect() as connection:
            frames = [
                dict(row)
                for row in connection.execute(
                    """
                    SELECT scenario_id, frame_id, timestamp, zone, description,
                           telemetry_json, video_confidence, clock
                    FROM frames
                    WHERE scenario_id = ? AND zone = ?
                    ORDER BY timestamp, frame_id
                    """,
                    (scenario_id, zone),
                )
            ]
            alerts = [
                dict(row)
                for row in connection.execute(
                    """
                    SELECT * FROM alerts
                    WHERE scenario_id = ? AND zone = ?
                    ORDER BY timestamp, alert_id
                    """,
                    (scenario_id, zone),
                )
            ]
        return [{"record_type": "frame", **row} for row in frames] + [
            {"record_type": "alert", **row} for row in alerts
        ]

    def get_entity_history(self, entity_id: str) -> list[dict]:
        """Return observations for an entity in chronological order."""
        with self._connect() as connection:
            return [
                dict(row)
                for row in connection.execute(
                    """
                    SELECT entity_id, scenario_id, frame_id, timestamp, zone,
                           evidence
                    FROM entity_observations
                    WHERE entity_id = ?
                    ORDER BY timestamp, frame_id
                    """,
                    (entity_id,),
                )
            ]

    def close(self) -> None:
        """Connections are short-lived; this method exists for API symmetry."""
        return None

    def __enter__(self) -> "SecurityDatabase":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
