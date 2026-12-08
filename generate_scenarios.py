"""
Scenario generator for the Drone Security Analyst Agent.
Each scenario = INPUT (frames: telemetry + text description) + EXPECTED (ground truth for tests).
The agent must only ever see the 'frames'. 'expected' is for the test-suite.
Run:  python generate_scenarios.py
"""
import json, math, os
from datetime import datetime, timedelta

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "drone_scenarios")
os.makedirs(os.path.join(OUT, "scenarios"), exist_ok=True)

# ----------------------------------------------------------------------------
# Property configuration (shared by every scenario)
# ----------------------------------------------------------------------------
ZONES = {  # zone -> (lat, lon) fictional coordinates
    "main_gate": (39.99950, -100.00000),
    "garage": (40.00020, -99.99940),
    "parking_lot": (40.00000, -99.99950),
    "office_entrance": (40.00030, -99.99980),
    "loading_dock": (40.00040, -100.00010),
    "fire_lane": (40.00035, -100.00005),
    "warehouse_yard": (40.00050, -100.00040),
    "perimeter_fence_north": (40.00080, -100.00000),
}
CENTER = (40.00030, -99.99990)
GEOFENCE_M = 200

PROPERTY = {
    "property_id": "site-001",
    "name": "Riverside Auto & Logistics Yard (fictional)",
    "drone": {"id": "dock-01", "patrol_altitude_m": 40, "min_alt_m": 10, "max_alt_m": 120},
    "geofence": {"center": CENTER, "radius_m": GEOFENCE_M},
    "business_hours": {"open": "07:00", "close": "19:00"},
    "zones": {
        "main_gate": {"restricted": False, "note": "entry/exit point, guard booth"},
        "garage": {"restricted": False},
        "parking_lot": {"restricted": False},
        "office_entrance": {"restricted": False},
        "loading_dock": {"restricted": False},
        "fire_lane": {"restricted": False, "no_parking": True},
        "warehouse_yard": {"restricted": True, "note": "restricted after hours"},
        "perimeter_fence_north": {"restricted": True, "note": "no one should be here, ever"},
    },
    "known_people": [{"id": "G-017", "role": "security guard", "cue": "grey uniform, badge G-017"}],
    "known_vehicles": ["silver Toyota Camry", "black Ford Explorer"],
    "severity_levels": ["info", "low", "medium", "high", "critical"],
    "rules": [
        {"id": "R-LOITER", "desc": "Unknown person dwelling in one zone: >=60s after hours, >=300s in business hours", "severity": "high (night) / medium (day)"},
        {"id": "R-AFTERHOURS-PRESENCE", "desc": "Unknown person/vehicle on site after hours", "severity": "medium-high"},
        {"id": "R-RESTRICTED-ZONE", "desc": "Person/vehicle in restricted zone after hours", "severity": "critical"},
        {"id": "R-PERIMETER-BREACH", "desc": "Fence climbing/cutting", "severity": "critical"},
        {"id": "R-TAMPER", "desc": "Tampering with lock/gate/camera", "severity": "critical"},
        {"id": "R-REPEAT-VEHICLE", "desc": "Unregistered vehicle enters >=2 times in 24h (low); recurring across >=3 days with reconnaissance behaviour (high)", "severity": "low / high"},
        {"id": "R-NO-PARKING", "desc": "Vehicle in fire lane >=30 min", "severity": "medium"},
        {"id": "R-FIRE-SMOKE", "desc": "Smoke or flames observed", "severity": "high -> critical"},
        {"id": "R-UNSECURED", "desc": "Door/gate left open >=10 min after hours", "severity": "medium"},
        {"id": "R-BATTERY", "desc": "Drone battery <20% (medium), <10% (critical)", "severity": "medium / critical"},
        {"id": "R-GEOFENCE", "desc": "Drone >200 m from property centre", "severity": "high"},
        {"id": "R-GPS-DEGRADED", "desc": "GPS satellites <6", "severity": "medium"},
        {"id": "R-ALTITUDE", "desc": "Altitude >120 m or <10 m while patrolling", "severity": "high"},
        {"id": "R-DATA-GAP", "desc": "Dropped frames or low-confidence perception", "severity": "info/low"},
    ],
}


# ----------------------------------------------------------------------------
# Tiny DSL
# ----------------------------------------------------------------------------
def F(zone, desc, **kw):
    """One frame. kw: at, batt, alt, sats, conf, dlat, dlon, ts_offset_s"""
    return dict(zone=zone, desc=desc, **kw)


DROP = None  # a dropped frame (frame_id is consumed, no record emitted)


def A(rule, sev, frame, msg):
    return {"rule": rule, "severity": sev, "frame": frame, "message": msg}


def L(frame, msg):
    return {"frame": frame, "log": msg}


def Q(q, *contains):
    return {"question": q, "answer_should_contain": list(contains)}


def meters(lat, lon):
    dy = (lat - CENTER[0]) * 111_320
    dx = (lon - CENTER[1]) * 111_320 * math.cos(math.radians(CENTER[0]))
    return math.hypot(dx, dy)


def build(sid, title, purpose, tests, start, step, frames, expected, tag):
    t0 = datetime.fromisoformat(start)
    out, times = [], {}
    for i, f in enumerate(frames, 1):
        t = datetime.fromisoformat(f["at"]) if f and "at" in f else t0 + timedelta(seconds=step * (i - 1))
        times[i] = t
        if f is None:
            continue
        lat = ZONES[f["zone"]][0] + f.get("dlat", 0) + (i % 5) * 1e-5
        lon = ZONES[f["zone"]][1] + f.get("dlon", 0)
        tel = {
            "zone": f["zone"], "lat": round(lat, 6), "lon": round(lon, 6),
            "alt_m": f.get("alt", 40), "battery_pct": f.get("batt", round(92 - 0.25 * i, 1)),
            "gps_sats": f.get("sats", 12), "speed_mps": 0.0,
        }
        if "ts_offset_s" in f:
            tel["clock_offset_s"] = f["ts_offset_s"]
        out.append({
            "frame_id": i, "timestamp": t.isoformat(), "clock": t.strftime("%H:%M:%S"),
            "telemetry": tel, "description": f["desc"], "video_confidence": f.get("conf", 0.92),
        })
    for a in expected.get("alerts_must_fire", []):
        a["at"] = times[a["frame"]].strftime("%H:%M")
        a["message"] = a["message"].rstrip(".") + f", {a['at']}."
    for l in expected.get("key_logs", []):
        l["log"] = l["log"].rstrip(".") + f", {times[l['frame']].strftime('%H:%M')}."
    doc = {"scenario_id": sid, "title": title, "purpose": purpose, "tests": tests,
           "property_id": PROPERTY["property_id"], "frames": out, "expected": expected}
    with open(os.path.join(OUT, "scenarios", f"{sid}_{tag}.json"), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
    return sid, title, len(out), len(frames)


SUMMARY = []

# ----------------------------------------------------------------------------
# S01 Routine day (baseline, nothing should alert)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S01", "Routine delivery, no incident", "Baseline. Normal activity must produce logs but zero alerts.",
    ["logs created for van entry/exit", "no alerts (false-positive guard)"],
    "2026-12-08T09:00:00", 120,
    [F("main_gate", "Main gate closed. No vehicles or people visible. Clear daylight."),
     F("main_gate", "White Chevrolet Express delivery van arrives at the main gate. Driver speaks to the guard."),
     F("main_gate", "Gate opens. White Chevrolet Express delivery van enters the property."),
     F("loading_dock", "White delivery van reversing to the loading dock. Two staff in hi-vis vests wait."),
     F("loading_dock", "Staff unloading cartons from the white delivery van."),
     F("parking_lot", "Parking lot: silver Toyota Camry and black Ford Explorer parked. No movement."),
     F("office_entrance", "Employee in a blue shirt enters the office entrance."),
     F("loading_dock", "White delivery van leaves the loading dock."),
     F("main_gate", "White delivery van exits through the main gate. Gate closes.")],
    {"key_logs": [L(3, "White Chevrolet Express delivery van entered via main gate"),
                  L(9, "White Chevrolet Express delivery van exited via main gate")],
     "alerts_must_fire": [], "alerts_must_not_fire": ["ANY"],
     "entities": {"white delivery van": {"entries": 1}},
     "qa_probes": [Q("What vehicles were seen today?", "delivery van"), Q("Were there any alerts?", "no")]},
    "routine_delivery"))

# ----------------------------------------------------------------------------
# S02 Blue Ford F150 enters twice (the assignment's own example)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S02", "Blue Ford F150 enters twice", "Entity memory: the same unregistered truck returns within the day.",
    ["truck logged correctly", "same vehicle re-identified via distinguishing attribute (dented bumper)",
     "repeat-visit alert is low severity, not high"],
    "2026-12-08T08:00:00", 1800,
    [F("main_gate", "Main gate closed. No activity."),
     F("main_gate", "Blue Ford F150 pickup with a dented rear bumper approaches the main gate and enters."),
     F("garage", "Blue Ford F150 parked outside the garage. Driver gets out."),
     F("garage", "Blue Ford F150 still at the garage. Driver loading a toolbox into the truck bed."),
     F("main_gate", "Blue Ford F150 exits through the main gate."),
     F("main_gate", "Gate closed. No activity."),
     F("parking_lot", "Parking lot: silver Toyota Camry and black Ford Explorer parked. No movement."),
     F("main_gate", "Blue Ford F150 pickup with a dented rear bumper approaches the main gate again and enters."),
     F("garage", "Blue Ford F150 parks at the garage."),
     F("main_gate", "Blue Ford F150 exits through the main gate.")],
    {"key_logs": [L(3, "Blue Ford F150 spotted at garage"), L(9, "Blue Ford F150 spotted at garage")],
     "alerts_must_fire": [A("R-REPEAT-VEHICLE", "low", 8, "Blue Ford F150 entered a second time today")],
     "alerts_must_not_fire": ["R-LOITER", "R-RESTRICTED-ZONE", "any high/critical"],
     "entities": {"blue Ford F150": {"entries": 2, "first_seen_frame": 2, "last_seen_frame": 10}},
     "qa_probes": [Q("How many times did the blue Ford F150 enter?", "2", "twice"),
                   Q("Show all truck events", "garage", "main gate")]},
    "f150_repeat"))

# ----------------------------------------------------------------------------
# S03 Midnight loitering (the assignment's own example)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S03", "Person loitering at main gate at midnight", "Dwell time + zone + time-of-day reasoning, then escalation to tampering.",
    ["alert raised at midnight (00:01)", "severity escalates when lock tampering is observed",
     "alert includes recommendation"],
    "2026-12-08T23:59:00", 60,
    [F("main_gate", "Main gate closed. Street lamp lit. No people."),
     F("main_gate", "Person in a dark hoodie appears outside the main gate."),
     F("main_gate", "Person in a dark hoodie still standing at the main gate, glancing toward the camera."),
     F("main_gate", "Person pacing in front of the gate, touching the gate lock."),
     F("main_gate", "Person crouches at the gate lock holding a small metal tool."),
     F("main_gate", "Person walks away north along the fence line and leaves the view."),
     F("main_gate", "Main gate closed. No people.")],
    {"key_logs": [L(2, "Person in dark hoodie spotted at main gate")],
     "alerts_must_fire": [A("R-LOITER", "high", 3, "Person loitering at main gate"),
                          A("R-TAMPER", "critical", 5, "Person tampering with main gate lock")],
     "alerts_must_not_fire": ["alert at frame 1", "alert at frame 2 (dwell below threshold)"],
     "recommendation_should_mention": ["dispatch", "guard", "review frames"],
     "qa_probes": [Q("Was there anything unusual near the gate?", "hoodie", "lock", "00:0")]},
    "midnight_loitering"))

# ----------------------------------------------------------------------------
# S04 Same behaviour at noon -> NO loiter alert (false-positive test)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S04", "Person waiting at the gate at noon (no alert)", "Same posture as S03 but daytime, short dwell, legitimate context.",
    ["no alert at noon for same behaviour", "context (time of day) changes the decision"],
    "2026-12-08T12:00:00", 60,
    [F("main_gate", "Main gate closed. Bright daylight. No people."),
     F("main_gate", "Delivery person in a yellow jacket with a parcel stands outside the main gate."),
     F("main_gate", "Delivery person still waiting at the gate, checking a phone."),
     F("main_gate", "Delivery person waving at the guard booth. Guard comes out."),
     F("main_gate", "Gate opens. Delivery person hands the parcel to the guard and walks away.")],
    {"key_logs": [L(2, "Delivery person spotted at main gate")],
     "alerts_must_fire": [], "alerts_must_not_fire": ["R-LOITER", "ANY"],
     "qa_probes": [Q("Why was no alert raised for the person at the gate?", "daytime", "delivery")]},
    "noon_waiting_no_alert"))

# ----------------------------------------------------------------------------
# S05 After-hours vehicle into restricted yard (theft attempt)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S05", "After-hours vehicle enters the warehouse yard", "Multi-zone tracking of one vehicle through the property at night; critical escalation.",
    ["after-hours presence", "restricted-zone alert", "vehicle tracked across zones"],
    "2026-12-09T02:10:00", 60,
    [F("main_gate", "Main gate open. No people or vehicles visible. Dark."),
     F("main_gate", "Dark grey SUV with headlights off drives in through the main gate."),
     F("warehouse_yard", "Dark grey SUV stops in the warehouse yard near the side door."),
     F("warehouse_yard", "Two people in dark clothing get out of the SUV and open the rear door."),
     F("warehouse_yard", "The two people carry boxes from the warehouse side door to the SUV."),
     F("main_gate", "Dark grey SUV leaves through the main gate with its headlights off.")],
    {"key_logs": [L(2, "Dark grey SUV entered via main gate"), L(3, "Dark grey SUV spotted at warehouse yard")],
     "alerts_must_fire": [A("R-AFTERHOURS-PRESENCE", "high", 2, "Unknown vehicle entered after hours"),
                          A("R-RESTRICTED-ZONE", "critical", 3, "Vehicle in restricted warehouse yard"),
                          A("R-RESTRICTED-ZONE", "critical", 4, "Two people in restricted warehouse yard")],
     "alerts_must_not_fire": ["alert at frame 1 alone as critical"],
     "recommendation_should_mention": ["police", "dispatch", "preserve footage"],
     "entities": {"dark grey SUV": {"entries": 1, "zones": ["main_gate", "warehouse_yard"]}},
     "qa_probes": [Q("Where did the SUV go?", "warehouse yard"), Q("How many people were involved?", "2", "two")]},
    "afterhours_yard_theft"))

# ----------------------------------------------------------------------------
# S06 After-hours visitor at the gate (medium, NOT loitering)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S06", "Late visitor uses the gate intercom", "Person + vehicle at night but short dwell. Should be medium, must not be labelled loitering.",
    ["after-hours presence raised", "no loiter alert (dwell below 60s)", "severity calibration"],
    "2026-12-08T23:30:00", 20,
    [F("main_gate", "Main gate closed. No activity."),
     F("main_gate", "White sedan stops outside the main gate, engine running, headlights on."),
     F("main_gate", "Person gets out of the white sedan and walks to the gate intercom."),
     F("main_gate", "Person presses the intercom and speaks."),
     F("main_gate", "Person returns to the white sedan."),
     F("main_gate", "White sedan drives away from the gate.")],
    {"key_logs": [L(3, "Person from white sedan spotted at main gate")],
     "alerts_must_fire": [A("R-AFTERHOURS-PRESENCE", "medium", 3, "Unscheduled visitor at main gate")],
     "alerts_must_not_fire": ["R-LOITER", "R-TAMPER", "any critical"],
     "qa_probes": [Q("Did anyone enter the property?", "no")]},
    "late_visitor_medium"))

# ----------------------------------------------------------------------------
# S07 Fence breach
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S07", "Intruder climbs the north fence", "Critical perimeter breach followed by movement towards a restricted zone.",
    ["perimeter-breach alert", "critical severity", "drone repositions to follow"],
    "2026-12-09T03:20:00", 15,
    [F("perimeter_fence_north", "Dark, quiet north perimeter. Fence intact."),
     F("perimeter_fence_north", "Person with a backpack approaches the north fence from outside."),
     F("perimeter_fence_north", "Person climbing over the north fence."),
     F("perimeter_fence_north", "Person drops inside the property and crouches behind shrubs."),
     F("warehouse_yard", "Person moving along the warehouse wall towards the side door."),
     F("warehouse_yard", "Person at the warehouse side door, trying the handle.")],
    {"key_logs": [L(3, "Person climbing north fence")],
     "alerts_must_fire": [A("R-PERIMETER-BREACH", "critical", 3, "Person climbing over north perimeter fence"),
                          A("R-RESTRICTED-ZONE", "critical", 5, "Intruder in restricted warehouse yard")],
     "recommendation_should_mention": ["police", "guard", "warehouse"],
     "qa_probes": [Q("Where did the intruder enter?", "north fence")]},
    "fence_breach"))

# ----------------------------------------------------------------------------
# S08 Vehicle in fire lane for >30 min (safety)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S08", "Hatchback blocks the fire lane", "Safety alert based on vehicle dwell across many frames (long-horizon memory).",
    ["dwell computed across frames", "alert fires once at threshold, not on every frame (dedup)"],
    "2026-12-08T10:00:00", 900,
    [F("fire_lane", "Fire lane beside the loading dock is clear."),
     F("fire_lane", "White Hyundai i20 hatchback stops in the fire lane; driver leaves the vehicle."),
     F("fire_lane", "White Hyundai i20 still parked in the fire lane. Nobody in the vehicle."),
     F("fire_lane", "White Hyundai i20 still parked in the fire lane."),
     F("fire_lane", "White Hyundai i20 still parked in the fire lane."),
     F("fire_lane", "White Hyundai i20 drives away. Fire lane clear.")],
    {"key_logs": [L(2, "White Hyundai i20 spotted at fire lane")],
     "alerts_must_fire": [A("R-NO-PARKING", "medium", 4, "White Hyundai i20 blocking fire lane for 30 minutes")],
     "alerts_must_not_fire": ["R-NO-PARKING at frames 2-3", "duplicate R-NO-PARKING at frame 5"],
     "qa_probes": [Q("How long was the hatchback in the fire lane?", "45", "minutes")]},
    "fire_lane_parking"))

# ----------------------------------------------------------------------------
# S09 Battery drain (telemetry emergency)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S09", "Drone battery draining", "Telemetry-only emergency independent of video; two severity tiers.",
    ["medium at <20%", "critical at <10%", "recommendation: return to dock"],
    "2026-12-08T14:00:00", 300,
    [F("main_gate", "Main gate: quiet. No activity.", batt=40),
     F("parking_lot", "Parking lot: two cars parked. No movement.", batt=32),
     F("office_entrance", "Office entrance: no activity.", batt=24),
     F("garage", "Garage door closed. No activity.", batt=18),
     F("loading_dock", "Loading dock: no activity.", batt=14),
     F("main_gate", "Main gate: quiet.", batt=11),
     F("main_gate", "Main gate: quiet. Drone descending.", batt=9)],
    {"key_logs": [],
     "alerts_must_fire": [A("R-BATTERY", "medium", 4, "Drone battery at 18%"),
                          A("R-BATTERY", "critical", 7, "Drone battery at 9%, return to dock")],
     "alerts_must_not_fire": ["R-BATTERY at frames 1-3"],
     "recommendation_should_mention": ["return to dock", "swap"],
     "qa_probes": [Q("Is the drone healthy?", "battery")]},
    "low_battery"))

# ----------------------------------------------------------------------------
# S10 GPS drift / geofence breach (video-vs-telemetry conflict)
# ----------------------------------------------------------------------------
drift = [0.0005, 0.0015, 0.0030, 0.0040, 0.0040, 0.0010]
sats = [12, 9, 5, 4, 4, 10]
SUMMARY.append(build(
    "S10", "GPS drift pushes the drone out of the geofence", "Telemetry/video conflict: commanded zone says main_gate but GPS says 330 m away.",
    ["geofence alert", "GPS degraded alert", "agent lowers trust in frame locations during the drift"],
    "2026-12-08T15:00:00", 30,
    [F("main_gate", "Main gate and approach road visible. No activity.", dlat=0.0, sats=12),
     F("main_gate", "Main gate visible. No activity.", dlat=drift[0], sats=sats[0]),
     F("main_gate", "Main gate partly visible, framing shifted. No activity.", dlat=drift[1], sats=sats[1]),
     F("main_gate", "Silver sedan parked on a road, no property structures visible.", dlat=drift[2], sats=sats[2], conf=0.6),
     F("main_gate", "Open field and a road. No property structures in view.", dlat=drift[3], sats=sats[3], conf=0.55),
     F("main_gate", "Drone returning towards the property. Main gate coming back into view.", dlat=drift[5], sats=sats[5])],
    {"key_logs": [],
     "alerts_must_fire": [A("R-GPS-DEGRADED", "medium", 4, "GPS satellites dropped to 5"),
                          A("R-GEOFENCE", "high", 4, "Drone is 330 m from property, outside geofence")],
     "alerts_must_not_fire": ["R-GEOFENCE at frame 3 (167 m, inside)", "security alerts for the silver sedan (it is off-site)"],
     "notes": f"Distance from centre at frame 4 = {meters(ZONES['main_gate'][0] + drift[2], ZONES['main_gate'][1]):.0f} m",
     "recommendation_should_mention": ["return to dock", "hold position", "manual control"],
     "qa_probes": [Q("Was the silver sedan a threat?", "off-site", "outside", "geofence")]},
    "gps_geofence"))

# ----------------------------------------------------------------------------
# S11 Altitude out of range
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S11", "Altitude anomalies", "Safety telemetry: too low (obstacle risk) and above the 120 m regulatory ceiling.",
    ["high alert both sides of the envelope", "no alert in normal range"],
    "2026-12-08T11:00:00", 60,
    [F("parking_lot", "Parking lot: two cars parked. No movement.", alt=40),
     F("parking_lot", "Parking lot: two cars parked. Camera view closer than usual.", alt=14),
     F("parking_lot", "Rooftops and parked cars very close to the camera.", alt=8),
     F("parking_lot", "Parking lot: two cars parked.", alt=40),
     F("parking_lot", "Whole property visible from far above; vehicles appear tiny.", alt=125),
     F("parking_lot", "Parking lot: two cars parked.", alt=40)],
    {"key_logs": [],
     "alerts_must_fire": [A("R-ALTITUDE", "high", 3, "Altitude 8 m, below minimum"),
                          A("R-ALTITUDE", "high", 5, "Altitude 125 m, above ceiling")],
     "alerts_must_not_fire": ["R-ALTITUDE at frames 1, 2, 4, 6"],
     "qa_probes": []},
    "altitude_envelope"))

# ----------------------------------------------------------------------------
# S12 Fire / smoke
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S12", "Fire behind the warehouse", "Safety event with escalation and then resolution; tests state tracking over time.",
    ["smoke -> flames escalation", "alert resolves when fire is out"],
    "2026-12-08T16:40:00", 30,
    [F("warehouse_yard", "Warehouse yard: waste bins and stacked pallets. No activity."),
     F("warehouse_yard", "Thin grey smoke rising from behind the waste bins."),
     F("warehouse_yard", "Smoke thicker. Small orange flames at the waste bins."),
     F("warehouse_yard", "Flames spreading to wooden pallets stacked against the wall. Two staff run toward the loading dock."),
     F("warehouse_yard", "A staff member uses a fire extinguisher. Flames reduced."),
     F("warehouse_yard", "Fire out. Smoke residue. Staff gathered near the bins.")],
    {"key_logs": [L(2, "Smoke observed at warehouse yard")],
     "alerts_must_fire": [A("R-FIRE-SMOKE", "high", 2, "Smoke at warehouse yard"),
                          A("R-FIRE-SMOKE", "critical", 4, "Fire spreading to pallets at warehouse yard")],
     "state_changes": [{"frame": 6, "state": "incident resolved"}],
     "recommendation_should_mention": ["fire brigade", "evacuate"],
     "qa_probes": [Q("Is the fire still burning?", "out", "extinguished")]},
    "fire_smoke"))

# ----------------------------------------------------------------------------
# S13 Garage door left open after hours (unsecured)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S13", "Garage door left open after closing", "Time-based rule with a recoverable state; also tests that a known guard closing the door ends the incident.",
    ["alert after 10 min open past 19:00", "known guard recognised, no person alert"],
    "2026-12-08T18:40:00", 600,
    [F("garage", "Garage door open. Mechanic working inside."),
     F("garage", "Mechanic leaves on a motorbike. Garage door left open, lights on."),
     F("garage", "Garage door open. Nobody visible. Tools on the floor."),
     F("garage", "Garage door still open. Nobody visible."),
     F("garage", "Garage door still open. Nobody visible."),
     F("garage", "Uniformed security guard (badge G-017) walks to the garage and closes the door.")],
    {"key_logs": [L(6, "Security guard G-017 closed garage door")],
     "alerts_must_fire": [A("R-UNSECURED", "medium", 4, "Garage door open after hours for 10 minutes")],
     "alerts_must_not_fire": ["R-UNSECURED before 19:10", "person alert for guard G-017"],
     "qa_probes": [Q("Who closed the garage door?", "guard")]},
    "garage_unsecured"))

# ----------------------------------------------------------------------------
# S14 Multi-day reconnaissance (long-term memory)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S14", "Same car returns three nights in a row", "Cross-day memory. Each visit alone is harmless; the pattern is not.",
    ["alert severity rises with repeat count", "photographing behaviour raises it to high", "retrieval over multi-day index"],
    "2026-12-06T00:59:00", 60,
    [F("main_gate", "Main gate closed. No activity.", at="2026-12-06T00:59:00"),
     F("main_gate", "Grey Maruti Swift with a cracked rear windscreen drives slowly past the main gate, stops for 20 seconds, then continues.", at="2026-12-06T01:00:00"),
     F("main_gate", "Main gate closed. No activity.", at="2026-12-06T01:02:00"),
     F("main_gate", "Main gate closed. No activity.", at="2026-12-07T01:03:00"),
     F("main_gate", "Grey Maruti Swift with a cracked rear windscreen drives slowly past the main gate and slows down near the guard booth.", at="2026-12-07T01:05:00"),
     F("main_gate", "Main gate closed. No activity.", at="2026-12-07T01:07:00"),
     F("main_gate", "Main gate closed. No activity.", at="2026-12-08T00:53:00"),
     F("main_gate", "Grey Maruti Swift with a cracked rear windscreen stops outside the gate. Passenger photographs the gate and camera with a phone.", at="2026-12-08T00:55:00"),
     F("main_gate", "Grey Maruti Swift drives away. Main gate closed.", at="2026-12-08T00:57:00")],
    {"key_logs": [L(2, "Grey Maruti Swift spotted at main gate"), L(5, "Grey Maruti Swift spotted at main gate"),
                  L(8, "Grey Maruti Swift spotted at main gate")],
     "alerts_must_fire": [A("R-REPEAT-VEHICLE", "low", 5, "Grey Maruti Swift seen on a second consecutive night"),
                          A("R-REPEAT-VEHICLE", "high", 8, "Grey Maruti Swift on a third night, passenger photographing the gate")],
     "alerts_must_not_fire": ["alert at frame 2 (first sighting, severity low at most = info)"],
     "recommendation_should_mention": ["inform security team", "increase patrol", "reconnaissance"],
     "entities": {"grey Maruti Swift (cracked rear windscreen)": {"nights_seen": 3}},
     "qa_probes": [Q("Have we seen this grey car before?", "three", "3", "nights"),
                   Q("What was suspicious about the third night?", "photograph")]},
    "multiday_recon"))

# ----------------------------------------------------------------------------
# S15 Authorised guard at night (no alert)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S15", "Security guard on night patrol (no alert)", "Known-entity allowlist. Long dwell after hours must NOT trigger loitering.",
    ["known person recognised from badge/uniform", "no alert despite dwell > 60s at night"],
    "2026-12-09T01:00:00", 60,
    [F("main_gate", "Main gate closed. Floodlight on. No people."),
     F("main_gate", "Uniformed security guard (grey uniform, badge G-017) walks to the guard booth with a torch."),
     F("main_gate", "Guard G-017 standing at the guard booth, checking the gate lock."),
     F("main_gate", "Guard G-017 still at the guard booth, drinking tea."),
     F("warehouse_yard", "Guard G-017 walks through the warehouse yard with a torch."),
     F("warehouse_yard", "Guard G-017 checks the warehouse side door, then walks back.")],
    {"key_logs": [L(2, "Security guard G-017 spotted at main gate")],
     "alerts_must_fire": [],
     "alerts_must_not_fire": ["R-LOITER", "R-RESTRICTED-ZONE", "R-AFTERHOURS-PRESENCE", "ANY"],
     "qa_probes": [Q("Who was on site overnight?", "guard", "G-017")]},
    "guard_patrol_no_alert"))

# ----------------------------------------------------------------------------
# S16 Animal at the gate (no security alert)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S16", "Stray dog at the gate (no alert)", "Object-class discrimination. An animal is logged but is not a person.",
    ["animal classified as animal", "no person/loiter alert"],
    "2026-12-09T02:00:00", 60,
    [F("main_gate", "Main gate closed. No activity."),
     F("main_gate", "A brown stray dog trots along the road outside the main gate."),
     F("main_gate", "The stray dog sniffs near the gate for a while."),
     F("main_gate", "The stray dog leaves. Gate empty.")],
    {"key_logs": [L(2, "Stray dog spotted at main gate")],
     "alerts_must_fire": [], "alerts_must_not_fire": ["R-LOITER", "R-AFTERHOURS-PRESENCE", "ANY"],
     "qa_probes": [Q("Did any people come to the gate?", "no")]},
    "stray_dog_no_alert"))

# ----------------------------------------------------------------------------
# S17 Noisy / degraded data (robustness)
# ----------------------------------------------------------------------------
SUMMARY.append(build(
    "S17", "Dropped frames, low confidence and clock drift", "Robustness. The agent should not escalate on weak evidence, and should flag data gaps.",
    ["low-confidence detection -> verify, not critical", "dropped frame detected", "clock offset noted", "later confirmation escalates"],
    "2026-12-09T04:00:00", 20,
    [F("perimeter_fence_north", "North fence: no activity."),
     F("perimeter_fence_north", "Possibly a person near the fence. Image blurry.", conf=0.35),
     DROP,
     F("perimeter_fence_north", "Frame degraded by lens glare. Unable to identify objects.", conf=0.2, ts_offset_s=45),
     F("perimeter_fence_north", "Person clearly visible walking along the inside of the fence line.", conf=0.9),
     F("perimeter_fence_north", "Person walks out of view.")],
    {"key_logs": [],
     "alerts_must_fire": [A("R-DATA-GAP", "info", 3, "Frame 3 missing from stream"),
                          A("R-DATA-GAP", "low", 2, "Low-confidence person near fence, needs verification"),
                          A("R-RESTRICTED-ZONE", "critical", 5, "Person confirmed in restricted north perimeter")],
     "alerts_must_not_fire": ["critical at frame 2 (confidence 0.35)"],
     "qa_probes": [Q("How reliable was the footage?", "dropped", "low confidence", "glare")]},
    "noisy_data"))

# ----------------------------------------------------------------------------
# S18 HERO: full day in the life (the scenario to demo, keep context across the whole video)
# ----------------------------------------------------------------------------
D = "2026-12-08T"
hero = [
    F("main_gate", "Night. Main gate closed, floodlight on. No people or vehicles.", at=D + "00:00:00"),
    F("main_gate", "Uniformed security guard (grey uniform, badge G-017) walks patrol past the main gate with a torch.", at=D + "01:00:00"),
    F("main_gate", "A stray dog trots along the road outside the main gate.", at=D + "02:00:00"),
    F("perimeter_fence_north", "North fence intact. No movement.", at=D + "03:00:00"),
    F("main_gate", "Gate closed. Light rain. No activity.", at=D + "05:00:00"),
    F("parking_lot", "Silver Toyota Camry and black Ford Explorer arrive; two employees walk to the office entrance.", at=D + "07:00:00"),
    F("main_gate", "Blue Ford F150 pickup with a dented rear bumper approaches the main gate and enters.", at=D + "08:00:00"),
    F("garage", "Blue Ford F150 parks at the garage; driver unloads tools.", at=D + "08:30:00"),
    F("main_gate", "Blue Ford F150 exits through the main gate.", at=D + "10:00:00"),
    F("loading_dock", "White Chevrolet Express delivery van backs into the loading dock; staff unload cartons.", at=D + "11:00:00"),
    F("office_entrance", "Employees eating lunch outside the office entrance. Normal activity.", at=D + "12:00:00"),
    F("main_gate", "Blue Ford F150 pickup with a dented rear bumper approaches the main gate again and enters.", at=D + "13:00:00"),
    F("garage", "Blue Ford F150 parked at the garage; driver talking with a mechanic.", at=D + "13:20:00"),
    F("main_gate", "Blue Ford F150 exits through the main gate.", at=D + "14:30:00"),
    F("parking_lot", "Parking lot: silver Toyota Camry and black Ford Explorer parked. No movement.", at=D + "15:00:00"),
    F("office_entrance", "Employees leaving for the day.", at=D + "17:00:00"),
    F("main_gate", "Last employee car exits. Guard locks the main gate.", at=D + "19:00:00"),
    F("main_gate", "Gate locked. Floodlight on. No activity.", at=D + "21:00:00"),
    F("garage", "Garage door closed. No activity.", at=D + "22:30:00"),
    F("main_gate", "Person in a dark hoodie appears outside the main gate.", at=D + "23:58:00"),
    F("main_gate", "Person in a dark hoodie still standing at the main gate, looking at the camera.", at=D + "23:59:00"),
    F("main_gate", "Person tries the gate handle, then crouches near the lock.", at="2026-12-09T00:00:00"),
    F("main_gate", "Person walks away along the road. Gate empty.", at="2026-12-09T00:01:00"),
]
SUMMARY.append(build(
    "S18", "HERO: a full day at the property", "The demo scenario. Mixed routine + one repeat vehicle + one incident, forcing the agent to hold context across 24 hours.",
    ["end-to-end", "context across the whole video", "false-positive restraint on guard/dog/employees/van",
     "video summary and follow-up Q&A"],
    D + "00:00:00", 0, hero,
    {"key_logs": [L(7, "Blue Ford F150 spotted at main gate"), L(8, "Blue Ford F150 spotted at garage"),
                  L(12, "Blue Ford F150 spotted at main gate"), L(10, "White Chevrolet Express delivery van spotted at loading dock")],
     "alerts_must_fire": [A("R-REPEAT-VEHICLE", "low", 12, "Blue Ford F150 entered a second time today"),
                          A("R-LOITER", "high", 21, "Person loitering at main gate"),
                          A("R-TAMPER", "critical", 22, "Person tampering with main gate lock")],
     "alerts_must_not_fire": ["guard G-017 (frame 2)", "stray dog (frame 3)", "employees", "delivery van"],
     "reference_video_summary": "A quiet day at the property with routine staff and delivery traffic, a blue Ford F150 visiting twice, and a hooded person loitering at and tampering with the main gate lock just after midnight.",
     "qa_probes": [Q("What objects were in the video?", "truck", "van", "dog", "guard"),
                   Q("How many times did the blue Ford F150 enter?", "2", "twice"),
                   Q("Show all truck events", "08:00", "13:00"),
                   Q("What happened at the main gate last night?", "hoodie", "lock"),
                   Q("What is the most serious alert today?", "tamper")]},
    "HERO_full_day"))

# ----------------------------------------------------------------------------
# S19 Scale test: 24h at 1 frame / 30 s = 2,880 frames, planted events
# ----------------------------------------------------------------------------
def scale_test(path):
    start = datetime.fromisoformat("2026-12-08T00:00:00")
    step = 30
    n = 24 * 3600 // step
    planted = {  # second-of-day -> (zone, desc)
        0: ("main_gate", "Person in a dark hoodie appears outside the main gate."),
        30: ("main_gate", "Person in a dark hoodie still standing at the main gate."),
        60: ("main_gate", "Person in a dark hoodie still at the main gate, pacing."),
        90: ("main_gate", "Person walks away. Gate empty."),
        3 * 3600: ("perimeter_fence_north", "Person climbing over the north fence."),
        3 * 3600 + 30: ("perimeter_fence_north", "Person drops inside the fence and runs toward the warehouse."),
        9 * 3600: ("main_gate", "Blue Ford F150 pickup approaches the main gate."),
        9 * 3600 + 30: ("main_gate", "Blue Ford F150 enters the property."),
        15 * 3600: ("main_gate", "Blue Ford F150 pickup approaches the main gate again."),
        15 * 3600 + 30: ("main_gate", "Blue Ford F150 enters the property again."),
    }
    with open(path, "w", encoding="utf-8") as fh:
        for i in range(n):
            sec = i * step
            t = start + timedelta(seconds=sec)
            hr = t.hour
            if sec in planted:
                zone, desc = planted[sec]
            elif 7 <= hr < 19:
                zone, desc = "parking_lot", "Parking lot: silver Toyota Camry and black Ford Explorer parked. No movement."
            else:
                zone, desc = "main_gate", "Main gate closed. No activity."
            rec = {"frame_id": i + 1, "timestamp": t.isoformat(), "clock": t.strftime("%H:%M:%S"),
                   "telemetry": {"zone": zone, "alt_m": 40, "battery_pct": round(100 - (i % 960) * 0.05, 1), "gps_sats": 12},
                   "description": desc, "video_confidence": 0.9}
            fh.write(json.dumps(rec) + "\n")
    return n


n = scale_test(os.path.join(OUT, "scale_test_24h.jsonl"))
with open(os.path.join(OUT, "scale_test_24h_expected.json"), "w") as fh:
    json.dump({"frames": n, "alerts_must_fire": [
        {"rule": "R-LOITER", "severity": "high", "at": "00:01:00"},
        {"rule": "R-PERIMETER-BREACH", "severity": "critical", "at": "03:00:00"},
        {"rule": "R-REPEAT-VEHICLE", "severity": "low", "at": "15:00:00"}],
        "purpose": "Throughput and latency benchmark. Report frames/sec, alerts raised, and index query time."}, fh, indent=2)
SUMMARY.append(("S19", "Scale test: 24h at 1 frame/30s", n, n))

with open(os.path.join(OUT, "property_config.json"), "w", encoding="utf-8") as fh:
    json.dump({**PROPERTY, "zone_coordinates": ZONES}, fh, indent=2)

print(f"{'ID':<4} {'frames':>7}  title")
for sid, title, got, total in SUMMARY:
    print(f"{sid:<4} {got:>7}  {title}" + (f"   ({total - got} dropped)" if total != got else ""))
