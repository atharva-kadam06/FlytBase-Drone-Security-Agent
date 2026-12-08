
import re
from dataclasses import dataclass
from datetime import datetime, time, timedelta

from src.entities import EntityTrack
from src.ingestion import Scenario


@dataclass
class SecurityAlert:
    rule_id: str
    severity: str
    title: str
    timestamp: datetime
    frame_id: int
    zone: str | None
    entity_id: str | None
    evidence: str
    recommended_action: str


def is_after_hours(timestamp: datetime, config: dict) -> bool:
    """Check whether a timestamp falls outside configured business hours."""

    opening = time.fromisoformat(config["business_hours"]["open"])
    closing = time.fromisoformat(config["business_hours"]["close"])

    current = timestamp.time()

    return current < opening or current >= closing


def detect_loitering(
    scenario: Scenario,
    tracks: list[EntityTrack],
    config: dict,
) -> list[SecurityAlert]:
    """Detect unknown people dwelling in one zone."""

    alerts = []

    for track in tracks:
        if track.entity_type != "person":
            continue

        # The configured security guard is a known person.
        if track.label.startswith("Security guard"):
            continue

        observations_by_zone = {}

        for observation in track.observations:
            zone = observation.zone

            if zone is None:
                continue

            observations_by_zone.setdefault(zone, []).append(observation)

        for zone, observations in observations_by_zone.items():
            observations.sort(key=lambda item: item.timestamp)

            first_seen = observations[0].timestamp

            for observation in observations[1:]:
                elapsed = (
                    observation.timestamp - first_seen
                ).total_seconds()

                after_hours = is_after_hours(
                    observation.timestamp, config
                )

                threshold_seconds = 60 if after_hours else 300

                if elapsed >= threshold_seconds:
                    severity = "high" if after_hours else "medium"

                    alerts.append(
                        SecurityAlert(
                            rule_id="R-LOITER",
                            severity=severity,
                            title=f"Unknown person loitering in {zone}",
                            timestamp=observation.timestamp,
                            frame_id=observation.frame_id,
                            zone=zone,
                            entity_id=track.entity_id,
                            evidence=observation.evidence,
                            recommended_action=(
                                "Notify security personnel, dispatch a "
                                "guard to investigate, and review the "
                                "associated frames."
                            ),
                        )
                    )

                    # Only one loiter alert per entity and zone.
                    break

    return alerts


def detect_tampering(
    scenario: Scenario,
) -> list[SecurityAlert]:
    """Detect explicit descriptions of gate, lock or perimeter tampering."""

    alerts = []

    tamper_pattern = re.compile(
        r"\b("
        r"small metal tool|"
        r"tries the gate handle|"
        r"trying the gate handle|"
        r"tampering with|"
        r"cutting the fence|"
        r"climbing the fence"
        r")\b",
        re.IGNORECASE,
    )

    for frame in scenario.frames:
        if not tamper_pattern.search(frame.description):
            continue

        zone = (
            frame.telemetry.zone
            if frame.telemetry is not None
            else None
        )

        alerts.append(
            SecurityAlert(
                rule_id="R-TAMPER",
                severity="critical",
                title="Possible gate or perimeter tampering",
                timestamp=frame.timestamp,
                frame_id=frame.frame_id,
                zone=zone,
                entity_id=None,
                evidence=frame.description,
                recommended_action=(
                    "Immediately notify security personnel, dispatch "
                    "a guard, and review the relevant footage."
                ),
            )
        )

    return alerts


def detect_repeat_vehicles(
    tracks: list[EntityTrack],
    config: dict,
) -> list[SecurityAlert]:
    """Detect unregistered vehicles entering at least twice in 24 hours."""

    alerts = []

    known_vehicles = {
        vehicle.casefold()
        for vehicle in config.get("known_vehicles", [])
    }

    for track in tracks:
        if track.entity_type != "vehicle":
            continue

        if track.label.casefold() in known_vehicles:
            continue

        entries = [
            observation
            for observation in track.observations
            if observation.zone == "main_gate"
            and re.search(
                r"\benters\b|\bentered\b",
                observation.evidence,
                re.IGNORECASE,
            )
        ]

        entries.sort(key=lambda item: item.timestamp)

        for index, observation in enumerate(entries):
            previous_entries = [
                entry
                for entry in entries[:index]
                if timedelta(0)
                <= observation.timestamp - entry.timestamp
                <= timedelta(hours=24)
            ]

            if previous_entries:
                alerts.append(
                    SecurityAlert(
                        rule_id="R-REPEAT-VEHICLE",
                        severity="low",
                        title=(
                            f"Unregistered vehicle {track.label} "
                            "entered more than once within 24 hours"
                        ),
                        timestamp=observation.timestamp,
                        frame_id=observation.frame_id,
                        zone="main_gate",
                        entity_id=track.entity_id,
                        evidence=observation.evidence,
                        recommended_action=(
                            "Review vehicle entry records and verify "
                            "the vehicle's purpose with site security."
                        ),
                    )
                )

                # One repeat-entry alert per vehicle track.
                break

    return alerts


def evaluate_rules(
    scenario: Scenario,
    tracks: list[EntityTrack],
    config: dict,
) -> list[SecurityAlert]:
    """Run the currently implemented deterministic security rules."""

    alerts = []

    alerts.extend(
        detect_loitering(scenario, tracks, config)
    )

    alerts.extend(
        detect_tampering(scenario)
    )

    alerts.extend(
        detect_repeat_vehicles(tracks, config)
    )

    return sorted(
        alerts,
        key=lambda alert: alert.timestamp,
    )
