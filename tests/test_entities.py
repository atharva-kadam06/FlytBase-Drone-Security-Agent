
from pathlib import Path

from src.ingestion import load_scenario
from src.entities import extract_entities, track_entities


SCENARIO_DIR = (
    Path(__file__).resolve().parents[1] / "scenario_inputs"
)


def test_extract_blue_ford_f150():
    entities = extract_entities(
        "Blue Ford F150 pickup with a dented rear bumper enters."
    )

    assert len(entities) == 1
    assert entities[0][0] == "vehicle"
    assert entities[0][2] == "Blue Ford F150"


def test_track_same_f150_across_frames():
    scenario = load_scenario(
        SCENARIO_DIR / "S18_HERO_full_day.json"
    )

    tracks = track_entities(scenario)

    f150 = [
        track for track in tracks
        if track.label == "Blue Ford F150"
    ]

    assert len(f150) == 1
    assert f150[0].frame_ids == [7, 8, 9, 12, 13, 14]


def test_detect_delivery_van():
    scenario = load_scenario(
        SCENARIO_DIR / "S18_HERO_full_day.json"
    )

    tracks = track_entities(scenario)

    van = [
        track for track in tracks
        if track.label == "White Chevrolet Express"
    ]

    assert len(van) == 1
    assert van[0].frame_ids == [10]


def test_detect_guard_and_dog():
    scenario = load_scenario(
        SCENARIO_DIR / "S18_HERO_full_day.json"
    )

    tracks = track_entities(scenario)

    labels = {track.label for track in tracks}

    assert "Security guard G-017" in labels
    assert "Dog" in labels


def test_hooded_person_tracking():
    scenario = load_scenario(
        SCENARIO_DIR / "S03_midnight_loitering.json"
    )

    tracks = track_entities(scenario)

    person = [
        track for track in tracks
        if track.label == "Person in dark hoodie"
    ]

    assert len(person) == 1
    assert person[0].frame_ids == [2, 3, 4, 5, 6]


def test_entity_ids_are_scenario_scoped():
    s03 = load_scenario(
        SCENARIO_DIR / "S03_midnight_loitering.json"
    )
    s18 = load_scenario(
        SCENARIO_DIR / "S18_HERO_full_day.json"
    )

    s03_tracks = track_entities(s03)
    s18_tracks = track_entities(s18)

    s03_person = next(
        t for t in s03_tracks
        if t.label == "Person in dark hoodie"
    )
    s18_person = next(
        t for t in s18_tracks
        if t.label == "Person in dark hoodie"
    )

    assert s03_person.entity_id != s18_person.entity_id
