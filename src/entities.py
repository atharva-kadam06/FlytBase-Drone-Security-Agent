
import re
from dataclasses import dataclass, field
from datetime import datetime

from src.ingestion import Scenario


@dataclass
class EntityObservation:
    entity_id: str
    entity_type: str
    label: str
    frame_id: int
    timestamp: datetime
    zone: str | None
    evidence: str


@dataclass
class EntityTrack:
    entity_id: str
    entity_type: str
    label: str
    first_seen: datetime
    last_seen: datetime
    frame_ids: list[int] = field(default_factory=list)
    zones: list[str] = field(default_factory=list)
    observations: list[EntityObservation] = field(default_factory=list)


# These patterns recognise only entities supported by our
# current simulated scenario descriptions.
VEHICLE_PATTERN = re.compile(
    r"\b(?P<color>blue|silver|black|white)\s+"
    r"(?P<model>toyota\s+camry|ford\s+explorer|"
    r"ford\s+f-?150|chevrolet\s+express)"
    r"(?:\s+(?:pickup|delivery van|van))?"
    r"(?:\s+with a dented rear bumper)?\b",
    re.IGNORECASE,
)

HOODIE_PATTERN = re.compile(
    r"\bperson in a dark hoodie\b",
    re.IGNORECASE,
)

GUARD_PATTERN = re.compile(
    r"\bsecurity guard\b",
    re.IGNORECASE,
)

BADGE_PATTERN = re.compile(
    r"\bbadge\s+([A-Z]-\d+)\b",
    re.IGNORECASE,
)

DOG_PATTERN = re.compile(
    r"\b(?:stray )?dog\b",
    re.IGNORECASE,
)


def extract_entities(description: str) -> list[tuple[str, str, str]]:
    """Extract recognised entities from one frame description.

    Returns tuples of (entity_type, entity_key, label).
    """

    found = {}

    for match in VEHICLE_PATTERN.finditer(description):
        color = match.group("color").lower()
        model = re.sub(
            r"\s+", "_", match.group("model").lower()
        ).replace("f-150", "f150")

        key = f"vehicle:{color}_{model}"
        label = f"{color.title()} {match.group('model').title()}"

        found[key] = ("vehicle", key, label)

    if HOODIE_PATTERN.search(description):
        key = "person:dark_hoodie"
        found[key] = ("person", key, "Person in dark hoodie")

    if GUARD_PATTERN.search(description):
        badge = BADGE_PATTERN.search(description)

        if badge:
            badge_id = badge.group(1).upper()
            key = f"person:security_guard_{badge_id}"
            label = f"Security guard {badge_id}"
        else:
            key = "person:security_guard"
            label = "Security guard"

        found[key] = ("person", key, label)

    if DOG_PATTERN.search(description):
        key = "animal:dog"
        found[key] = ("animal", key, "Dog")

    return list(found.values())



def track_entities(scenario: Scenario) -> list[EntityTrack]:
    """Track recognised entities across frames in one scenario."""

    tracks: dict[str, EntityTrack] = {}

    active_hoodie_entity_id = None
    active_hoodie_zone = None

    continuation_pattern = re.compile(
        r"\bperson\b.*\b("
        r"pacing|paces|crouches|crouching|tries|trying|"
        r"walks|walking|standing|touching|looking|glancing"
        r")\b",
        re.IGNORECASE,
    )

    exit_pattern = re.compile(
        r"\b(walks away|leaves the view|leaves view)\b",
        re.IGNORECASE,
    )

    for frame in scenario.frames:
        entities = extract_entities(frame.description)

        zone = (
            frame.telemetry.zone
            if frame.telemetry is not None
            else None
        )

        hoodie_present = any(
            entity[1] == "person:dark_hoodie"
            for entity in entities
        )

        # Remember the hoodie identity when explicitly recognised.
        if hoodie_present:
            active_hoodie_entity_id = (
                f"{scenario.scenario_id}:person:dark_hoodie"
            )
            active_hoodie_zone = zone

        # Associate subsequent generic person descriptions with
        # the active hoodie track only in the same zone.
        elif (
            active_hoodie_entity_id is not None
            and zone == active_hoodie_zone
            and continuation_pattern.search(frame.description)
        ):
            entities.append((
                "person",
                "person:dark_hoodie",
                "Person in dark hoodie",
            ))

        for entity_type, entity_key, label in entities:
            entity_id = f"{scenario.scenario_id}:{entity_key}"

            observation = EntityObservation(
                entity_id=entity_id,
                entity_type=entity_type,
                label=label,
                frame_id=frame.frame_id,
                timestamp=frame.timestamp,
                zone=zone,
                evidence=frame.description,
            )

            if entity_id not in tracks:
                tracks[entity_id] = EntityTrack(
                    entity_id=entity_id,
                    entity_type=entity_type,
                    label=label,
                    first_seen=frame.timestamp,
                    last_seen=frame.timestamp,
                )

            track = tracks[entity_id]
            track.last_seen = frame.timestamp
            track.frame_ids.append(frame.frame_id)

            if zone and zone not in track.zones:
                track.zones.append(zone)

            track.observations.append(observation)

        # Stop associating later observations after the person leaves.
        if exit_pattern.search(frame.description):
            active_hoodie_entity_id = None
            active_hoodie_zone = None

    return list(tracks.values())
