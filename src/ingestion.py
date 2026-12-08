
import json
from datetime import datetime
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class Telemetry(BaseModel):
    model_config = ConfigDict(extra="allow")

    zone: Optional[str] = None
    lat: Optional[float] = None
    lon: Optional[float] = None
    alt_m: Optional[float] = None
    battery_pct: Optional[float] = None
    gps_sats: Optional[int] = None
    speed_mps: Optional[float] = None


class DroneFrame(BaseModel):
    model_config = ConfigDict(extra="allow")

    frame_id: int
    timestamp: datetime
    clock: Optional[str] = None
    telemetry: Optional[Telemetry] = None
    description: str
    video_confidence: Optional[float] = Field(
        default=None, ge=0.0, le=1.0
    )


class Scenario(BaseModel):
    scenario_id: str
    title: str
    purpose: Optional[str] = None
    property_id: Optional[str] = None
    frames: list[DroneFrame]


# Only these fields are allowed into the application.
# The "expected" field is deliberately excluded.
SAFE_SCENARIO_FIELDS = {
    "scenario_id",
    "title",
    "purpose",
    "property_id",
    "frames",
}


def load_scenario(file_path: str | Path) -> Scenario:
    """Load and validate one scenario JSON file."""

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Scenario file not found: {path}")

    if path.suffix.lower() != ".json":
        raise ValueError("Only JSON scenario files are supported.")

    with path.open("r", encoding="utf-8") as file:
        raw_data = json.load(file)

    if not isinstance(raw_data, dict):
        raise ValueError("Scenario JSON must contain a JSON object.")

    # Explicitly exclude expected and all other unapproved top-level fields.
    safe_data = {
        key: value
        for key, value in raw_data.items()
        if key in SAFE_SCENARIO_FIELDS
    }

    return Scenario.model_validate(safe_data)



def load_scenarios(directory: str | Path) -> list[Scenario]:
    """Load scenario JSON files, excluding property configuration."""

    folder = Path(directory)

    if not folder.is_dir():
        raise NotADirectoryError(f"Scenario directory not found: {folder}")

    scenario_files = sorted(
        path for path in folder.glob("*.json")
        if path.name != "property_config.json"
    )

    if not scenario_files:
        raise FileNotFoundError(f"No JSON scenarios found in: {folder}")

    return [load_scenario(path) for path in scenario_files]
