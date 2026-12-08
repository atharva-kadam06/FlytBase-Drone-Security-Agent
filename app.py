"""AERIS - Drone Security Intelligence dashboard for the FlytBase Drone Security Agent.

Run from the project root:  uv run streamlit run app.py

The dashboard only *reads* the SQLite database (read-only connections) and only
runs the existing pipeline when the user clicks "Run Scenario Analysis".
"""

from __future__ import annotations

import html
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from src.database import DEFAULT_DB_PATH, SecurityDatabase
from src.pipeline import load_property_config, run_pipeline

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #
st.set_page_config(page_title="AERIS | Drone Security Intelligence",
                   page_icon="🛰️", layout="wide")

DEFAULT_SCENARIO_DIR = "scenario_inputs"
DEFAULT_CONFIG_PATH = "scenario_inputs/property_config.json"
TABLES = ("scenarios", "frames", "entities", "entity_observations", "alerts")
SECTIONS = ["Overview", "Security Analytics", "Incident Register",
            "Entity Intelligence", "Frame Explorer", "System Information"]

# Rules actually emitted by src.security_rules.evaluate_rules().
IMPLEMENTED_RULES = {"R-LOITER", "R-TAMPER", "R-REPEAT-VEHICLE"}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_COLORS = {"critical": "#E5484D", "high": "#F08A3C", "medium": "#E6B93A",
                   "low": "#3985D6", "info": "#7C8CA3"}

CSS = """
<style>
.stApp {background:#101827;color:#F4F7FB;}
[data-testid="stHeader"] {background:transparent;}
[data-testid="stSidebar"] {background:#0B1220;border-right:1px solid rgba(57,197,216,.15);}
.stApp h1,.stApp h2,.stApp h3,.stApp h4,.stApp p,.stApp label,.stApp li,
.stApp [data-testid="stMarkdownContainer"] {color:#F4F7FB;}
.block-container {padding-top:2rem;max-width:1400px;}
[data-testid="stSidebar"] .stButton>button {width:100%;border-radius:10px;
  border:1px solid rgba(57,197,216,.4);background:#1D2A3B;color:#F4F7FB;}
[data-testid="stSidebar"] .stButton>button:hover {border-color:#39C5D8;color:#39C5D8;}
.brand {font-size:1.9rem;font-weight:800;letter-spacing:.14em;color:#F4F7FB;margin:0;}
.brand-sub {color:#39C5D8;font-size:.8rem;margin-top:-4px;}
.tagline {color:#A9BBD0;margin:0 0 .6rem 0;}
.chip {display:inline-block;padding:4px 12px;margin:0 8px 8px 0;border-radius:999px;
  background:#1D2A3B;border:1px solid rgba(169,187,208,.2);color:#A9BBD0;font-size:.8rem;}
.chip b {color:#F4F7FB;font-weight:600;}
.kpi {background:#1D2A3B;border:1px solid rgba(57,197,216,.18);border-radius:16px;
  padding:18px 20px;height:100%;}
.kpi .l {color:#A9BBD0;font-size:.8rem;}
.kpi .v {color:#F4F7FB;font-size:2.2rem;font-weight:700;line-height:1.2;}
.kpi .s {color:#39C5D8;font-size:.75rem;}
.panel {background:#1D2A3B;border:1px solid rgba(169,187,208,.15);border-radius:14px;
  padding:18px 22px;margin-bottom:12px;}
.panel .k {color:#A9BBD0;font-size:.78rem;margin-top:10px;}
.panel .t {color:#F4F7FB;}
.badge {display:inline-block;padding:2px 10px;border-radius:6px;font-weight:700;
  font-size:.78rem;color:#101827;}
.note {border-left:3px solid #3985D6;background:rgba(57,133,214,.1);padding:10px 14px;
  border-radius:6px;color:#A9BBD0;font-size:.85rem;}
</style>
"""


# --------------------------------------------------------------------------- #
# Data access (read-only, cached; cache key includes the DB file mtime)
# --------------------------------------------------------------------------- #
def db_mtime(path: str) -> float:
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0.0


@st.cache_data(ttl=30, show_spinner=False)
def _query(db_path: str, mtime: float, sql: str, params: tuple = ()) -> pd.DataFrame:
    """Run a parameterised read-only query. Returns an empty frame on any failure."""
    path = Path(db_path)
    if not path.is_file():
        return pd.DataFrame()
    try:
        uri = f"{path.resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            return pd.read_sql_query(sql, conn, params=params)
    except (sqlite3.Error, ValueError):
        return pd.DataFrame()


def q(sql: str, params: tuple = ()) -> pd.DataFrame:
    path = st.session_state.db_path
    return _query(path, db_mtime(path), sql, params)


@st.cache_data(ttl=30, show_spinner=False)
def _db_status(db_path: str, mtime: float) -> dict[str, Any]:
    status: dict[str, Any] = {"state": "missing", "counts": {}, "detail": ""}
    path = Path(db_path)
    if not path.is_file():
        status["detail"] = "Database file not found. Run Scenario Analysis to create it."
        return status
    try:
        uri = f"{path.resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            present = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            missing = [t for t in TABLES if t not in present]
            if missing:
                status.update(state="no_tables",
                              detail="Missing tables: " + ", ".join(missing))
                return status
            counts = {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                      for t in TABLES}  # table names come from the fixed TABLES tuple
    except sqlite3.Error as exc:
        status.update(state="error", detail=f"Cannot read database: {exc}")
        return status
    status["counts"] = counts
    if counts["frames"] == 0 and counts["alerts"] == 0:
        status.update(state="empty", detail="Database is valid but contains no records yet.")
    else:
        status.update(state="ready", detail="Database ready.")
    return status


def db_status() -> dict[str, Any]:
    path = st.session_state.db_path
    return _db_status(path, db_mtime(path))


@st.cache_data(ttl=30, show_spinner=False)
def _load_config(config_path: str, mtime: float) -> tuple[dict | None, str | None]:
    try:
        return load_property_config(config_path), None
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return None, str(exc)


def load_config() -> tuple[dict | None, str | None]:
    path = st.session_state.config_path
    return _load_config(path, db_mtime(path))


def clear_data_cache() -> None:
    st.cache_data.clear()
    st.session_state.last_refresh = datetime.now()


def to_datetime(series: pd.Series) -> pd.Series:
    """Parse stored ISO strings, ignoring any timezone suffix (scenario clock time)."""
    return pd.to_datetime(series.astype(str).str[:19], errors="coerce")


# --------------------------------------------------------------------------- #
# UI helpers
# --------------------------------------------------------------------------- #
def esc(value: Any) -> str:
    return html.escape("" if value is None or (isinstance(value, float) and pd.isna(value))
                       else str(value))


def severity_badge(severity: str) -> str:
    sev = str(severity).lower()
    return (f'<span class="badge" style="background:{SEVERITY_COLORS.get(sev, "#7C8CA3")}">'
            f"{esc(sev.upper())}</span>")


def kpi_card(label: str, value: int, sub: str) -> str:
    return (f'<div class="kpi"><div class="l">{esc(label)}</div>'
            f'<div class="v">{value:,}</div><div class="s">{esc(sub)}</div></div>')


def chip(label: str, value: str) -> str:
    return f'<span class="chip">{esc(label)}: <b>{esc(value)}</b></span>'


def empty_state(message: str = "No data yet.") -> None:
    st.info(f"{message} Use **Run Scenario Analysis** in the sidebar to process the "
            "scenario files and populate the database.")


def need_data(feature: str) -> bool:
    """Show an explanatory empty state and return False if the DB has no records."""
    status = db_status()
    if status["state"] == "ready":
        return True
    st.warning(f"{feature}: {status['detail']}")
    empty_state()
    return False


# --------------------------------------------------------------------------- #
# Sidebar and header
# --------------------------------------------------------------------------- #
def init_state() -> None:
    defaults = {
        "db_path": str(DEFAULT_DB_PATH).replace("\\", "/"),
        "scenario_dir": DEFAULT_SCENARIO_DIR,
        "config_path": DEFAULT_CONFIG_PATH,
        "section": SECTIONS[0],
        "last_refresh": datetime.now(),
        "analysis": {"status": "idle", "time": None, "message": "", "result": None},
    }
    for key, value in defaults.items():
        st.session_state.setdefault(key, value)


def run_analysis() -> None:
    """Execute the existing pipeline. Called only from the sidebar button."""
    scen_dir, cfg, db = (st.session_state.scenario_dir, st.session_state.config_path,
                         st.session_state.db_path)
    try:
        with st.sidebar, st.spinner("Processing scenarios..."):
            result = run_pipeline(scen_dir, db_path=db, config_path=cfg)
        st.session_state.analysis = {
            "status": "success", "time": datetime.now(), "result": result,
            "message": f"{result['scenario_count']} scenario(s), "
                       f"{result['total_entities']} entities, {result['total_alerts']} alerts."}
        clear_data_cache()
        st.sidebar.success("Analysis complete.")
    except Exception as exc:  # surface any pipeline/validation error to the user
        st.session_state.analysis = {"status": "failed", "time": datetime.now(),
                                     "result": None, "message": f"{type(exc).__name__}: {exc}"}
        st.sidebar.error(f"Analysis failed: {exc}")


def render_sidebar() -> str:
    with st.sidebar:
        st.markdown('<p class="brand">AERIS</p><div class="brand-sub">'
                    "Drone Security Intelligence</div>", unsafe_allow_html=True)
        st.divider()
        st.radio("Navigation", SECTIONS, key="section", label_visibility="collapsed")
        st.divider()
        st.text_input("Database path", key="db_path")
        st.text_input("Scenario directory", key="scenario_dir")
        st.text_input("Property configuration", key="config_path")
        if st.button("Refresh Dashboard"):
            clear_data_cache()
        run_clicked = st.button("Run Scenario Analysis", type="primary")
    if run_clicked:
        run_analysis()
    return st.session_state.section


def render_header() -> None:
    config, config_error = load_config()
    prop = (config or {}).get("name") or "Property configuration unavailable"
    status = db_status()
    analysis = st.session_state.analysis
    labels = {"missing": "Not created", "no_tables": "Incomplete", "empty": "Empty",
              "ready": "Ready", "error": "Error"}
    if analysis["status"] == "idle":
        analysis_text = "Not run in this session"
    else:
        analysis_text = f"{analysis['status'].title()} at {analysis['time']:%H:%M:%S}"
    mtime = db_mtime(st.session_state.db_path)
    updated = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S") if mtime else "n/a"

    st.markdown('<p class="brand">AERIS</p>'
                '<p class="tagline">See the site. Understand the signal.</p>',
                unsafe_allow_html=True)
    st.markdown(
        chip("Property", prop) + chip("Database", labels[status["state"]])
        + chip("Analysis", analysis_text) + chip("Database updated", updated)
        + chip("Dashboard refreshed", f"{st.session_state.last_refresh:%H:%M:%S}"),
        unsafe_allow_html=True)
    if config_error:
        st.caption(f"Configuration: {config_error}")
    if analysis["status"] == "failed":
        st.error(f"Last analysis failed: {analysis['message']}")


# --------------------------------------------------------------------------- #
# Sections
# --------------------------------------------------------------------------- #
def kpi_values() -> dict[str, int]:
    df = q("""SELECT
        (SELECT COUNT(*) FROM frames) AS frames,
        (SELECT COUNT(*) FROM entities) AS entities,
        (SELECT COUNT(*) FROM alerts) AS alerts,
        (SELECT COUNT(*) FROM alerts WHERE lower(severity) = 'critical') AS critical,
        (SELECT COUNT(DISTINCT zone) FROM frames
            WHERE zone IS NOT NULL AND zone <> '') AS zones""")
    if df.empty:
        return {k: 0 for k in ("frames", "entities", "alerts", "critical", "zones")}
    return {k: int(df.iloc[0][k]) for k in df.columns}


def render_kpis() -> None:
    v = kpi_values()
    cards = [("Frames analysed", v["frames"], "from SQLite"),
             ("Tracked entities", v["entities"], "text-based tracking"),
             ("Security alerts", v["alerts"], "3 implemented rules"),
             ("Critical alerts", v["critical"], "severity = critical"),
             ("Zones observed", v["zones"], "distinct frame zones")]
    for col, (label, value, sub) in zip(st.columns(len(cards)), cards):
        col.markdown(kpi_card(label, value, sub), unsafe_allow_html=True)


def alerts_df() -> pd.DataFrame:
    return q("""SELECT alert_id, scenario_id, rule_id, lower(severity) AS severity, title,
                        timestamp, frame_id, COALESCE(zone, '') AS zone, entity_id,
                        evidence, recommended_action
                 FROM alerts ORDER BY timestamp, alert_id""")


def render_overview() -> None:
    render_kpis()
    st.write("")
    status = db_status()
    if status["state"] != "ready":
        st.warning(status["detail"])
        empty_state()
        return
    left, right = st.columns([3, 2])
    with left:
        st.subheader("Scenario summary")
        df = q("""SELECT s.scenario_id, s.title,
                    (SELECT COUNT(*) FROM frames f WHERE f.scenario_id = s.scenario_id) AS frames,
                    (SELECT COUNT(*) FROM entities e WHERE e.scenario_id = s.scenario_id) AS entities,
                    (SELECT COUNT(*) FROM alerts a WHERE a.scenario_id = s.scenario_id) AS alerts
                  FROM scenarios s ORDER BY s.scenario_id""")
        if df.empty:
            st.caption("No scenarios stored.")
        else:
            st.dataframe(df, hide_index=True)
    with right:
        st.subheader("Most recent alerts")
        alerts = alerts_df()
        if alerts.empty:
            st.caption("No alerts were generated for the processed scenarios.")
        for _, row in alerts.sort_values("timestamp", ascending=False).head(5).iterrows():
            st.markdown(
                f'<div class="panel">{severity_badge(row.severity)} '
                f'<span class="t">{esc(row.title)}</span>'
                f'<div class="k">{esc(row.rule_id)} · {esc(row.zone or "unknown zone")} · '
                f'{esc(row.timestamp)}</div></div>', unsafe_allow_html=True)


def render_analytics() -> None:
    if not need_data("Security analytics"):
        return
    alerts = alerts_df()
    if alerts.empty:
        st.info("The database has frames but no alerts, so there is nothing to chart.")
        return
    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Alert severity distribution")
        sev = alerts.groupby("severity").size().reset_index(name="alerts")
        sev["color"] = sev["severity"].map(SEVERITY_COLORS).fillna("#7C8CA3")
        st.bar_chart(sev, x="severity", y="alerts", color="color")
    with c2:
        st.subheader("Security rule distribution")
        rules = alerts.groupby("rule_id").size().reset_index(name="alerts")
        st.bar_chart(rules, x="rule_id", y="alerts", color="#39C5D8")
    c3, c4 = st.columns(2)
    with c3:
        st.subheader("Zone-wise alert distribution")
        zones = alerts.assign(zone=alerts["zone"].replace("", "unknown")) \
            .groupby("zone").size().reset_index(name="alerts")
        st.bar_chart(zones, x="zone", y="alerts", color="#3985D6")
    with c4:
        st.subheader("Incident activity timeline")
        ts = alerts.assign(hour=to_datetime(alerts["timestamp"]).dt.floor("h")).dropna(subset=["hour"])
        if ts.empty:
            st.caption("Alert timestamps could not be parsed.")
        else:
            wide = ts.pivot_table(index="hour", columns="severity", values="alert_id",
                                  aggfunc="count", fill_value=0)
            st.bar_chart(wide, color=[SEVERITY_COLORS.get(c, "#7C8CA3") for c in wide.columns])
    st.caption("Timeline shows scenario timestamps (hourly buckets), not live current time.")


def render_incidents() -> None:
    if not need_data("Incident register"):
        return
    alerts = alerts_df()
    if alerts.empty:
        st.info("No alerts were generated for the processed scenarios.")
        return
    f1, f2, f3, f4 = st.columns(4)
    sev = f1.multiselect("Severity", [s for s in SEVERITY_ORDER if s in set(alerts.severity)])
    zone = f2.multiselect("Zone", sorted(set(alerts.zone) - {""}))
    rule = f3.multiselect("Rule ID", sorted(set(alerts.rule_id)))
    scen = f4.multiselect("Scenario", sorted(set(alerts.scenario_id)))
    text = st.text_input("Search", placeholder="Search title, evidence, zone or entity")
    mask = pd.Series(True, index=alerts.index)
    for column, chosen in (("severity", sev), ("zone", zone), ("rule_id", rule),
                           ("scenario_id", scen)):
        if chosen:
            mask &= alerts[column].isin(chosen)
    if text.strip():
        hay = alerts[["title", "evidence", "zone", "entity_id", "rule_id"]].astype(str) \
            .agg(" ".join, axis=1)
        mask &= hay.str.contains(text.strip(), case=False, regex=False)
    shown = alerts[mask].reset_index(drop=True)
    st.caption(f"{len(shown)} of {len(alerts)} alerts")
    if shown.empty:
        st.info("No alerts match the current filters.")
        return
    view = shown[["timestamp", "severity", "title", "rule_id", "zone", "entity_id",
                  "frame_id", "scenario_id"]].copy()
    view["severity"] = view["severity"].str.upper()
    event = st.dataframe(view, hide_index=True, on_select="rerun",
                         selection_mode="single-row", key="incident_table")
    rows = event.selection.rows if event and event.selection else []
    st.subheader("Alert detail")
    if not rows:
        st.markdown('<div class="note">Select a row in the table to see its details.</div>',
                    unsafe_allow_html=True)
        return
    a = shown.iloc[rows[0]]
    st.markdown(
        f'<div class="panel"><div>{severity_badge(a.severity)} '
        f'<span class="t" style="font-size:1.1rem;font-weight:600">{esc(a.title)}</span></div>'
        f'<div class="k">Rule</div><div class="t">{esc(a.rule_id)}</div>'
        f'<div class="k">Timestamp</div><div class="t">{esc(a.timestamp)}</div>'
        f'<div class="k">Zone</div><div class="t">{esc(a.zone or "not recorded")}</div>'
        f'<div class="k">Associated entity</div><div class="t">{esc(a.entity_id or "none (frame-level alert)")}</div>'
        f'<div class="k">Scenario / frame</div><div class="t">{esc(a.scenario_id)} / frame {esc(a.frame_id)}</div>'
        f'<div class="k">Evidence</div><div class="t">{esc(a.evidence)}</div>'
        f'<div class="k">Recommended action</div><div class="t">{esc(a.recommended_action)}</div>'
        "</div>", unsafe_allow_html=True)


def render_entities() -> None:
    if not need_data("Entity intelligence"):
        return
    ents = q("""SELECT e.entity_id, e.scenario_id, e.entity_type, e.label, e.first_seen,
                       e.last_seen, COUNT(o.frame_id) AS observations,
                       COALESCE(GROUP_CONCAT(DISTINCT o.zone), '') AS zones
                FROM entities e
                LEFT JOIN entity_observations o ON o.entity_id = e.entity_id
                GROUP BY e.entity_id ORDER BY e.first_seen, e.entity_id""")
    if ents.empty:
        st.info("No entities were tracked in the processed scenarios.")
        return
    types = st.multiselect("Entity type", sorted(set(ents.entity_type)))
    if types:
        ents = ents[ents.entity_type.isin(types)].reset_index(drop=True)
    st.dataframe(ents, hide_index=True)
    if ents.empty:
        return
    choice = st.selectbox("Entity history", ents["entity_id"].tolist())
    row = ents[ents.entity_id == choice].iloc[0]
    st.markdown(
        f'<div class="panel"><span class="t" style="font-weight:600">{esc(row.label)}</span>'
        f'<div class="k">{esc(row.entity_type)} · {esc(row.observations)} observation(s) · '
        f'{esc(row.first_seen)} to {esc(row.last_seen)}</div></div>', unsafe_allow_html=True)
    history = pd.DataFrame(_entity_history(st.session_state.db_path,
                                           db_mtime(st.session_state.db_path), choice))
    if history.empty:
        st.caption("No observation history stored for this entity.")
    else:
        st.dataframe(history[["timestamp", "frame_id", "zone", "evidence"]], hide_index=True)
    related = alerts_df()
    related = related[related.entity_id == choice]
    if not related.empty:
        st.markdown("**Alerts linked to this entity**")
        st.dataframe(related[["timestamp", "severity", "rule_id", "title", "zone", "frame_id"]],
                     hide_index=True)


@st.cache_data(ttl=30, show_spinner=False)
def _entity_history(db_path: str, mtime: float, entity_id: str) -> list[dict]:
    """Entity history via the existing SecurityDatabase.get_entity_history()."""
    if not Path(db_path).is_file():
        return []
    try:
        with SecurityDatabase(db_path) as database:
            return database.get_entity_history(entity_id)
    except sqlite3.Error:
        return []


def render_frames() -> None:
    if not need_data("Frame explorer"):
        return
    frames = q("""SELECT scenario_id, frame_id, timestamp, clock, COALESCE(zone, '') AS zone,
                         description, video_confidence, telemetry_json
                  FROM frames ORDER BY scenario_id, frame_id""")
    if frames.empty:
        st.info("No frames are stored.")
        return
    c1, c2, c3 = st.columns([1, 1, 2])
    scen = c1.selectbox("Scenario", ["All"] + sorted(set(frames.scenario_id)))
    zone = c2.selectbox("Zone", ["All"] + sorted(set(frames.zone) - {""}))
    text = c3.text_input("Search descriptions")
    if scen != "All":
        frames = frames[frames.scenario_id == scen]
    if zone != "All":
        frames = frames[frames.zone == zone]
    if text.strip():
        frames = frames[frames.description.str.contains(text.strip(), case=False, regex=False)]
    frames = frames.reset_index(drop=True)
    st.caption(f"{len(frames)} frame(s)")
    if frames.empty:
        st.info("No frames match the current filters.")
        return
    view = frames.drop(columns=["telemetry_json"])
    event = st.dataframe(view, hide_index=True, on_select="rerun",
                         selection_mode="single-row", key="frame_table")
    rows = event.selection.rows if event and event.selection else []
    if not rows:
        st.markdown('<div class="note">Select a frame to inspect its telemetry, tracked '
                    "entities and alerts. Frames are text descriptions; no video or images "
                    "are stored.</div>", unsafe_allow_html=True)
        return
    fr = frames.iloc[rows[0]]
    st.subheader(f"{fr.scenario_id} · frame {fr.frame_id}")
    st.markdown(f'<div class="panel"><div class="k">{esc(fr.timestamp)} · zone '
                f'{esc(fr.zone or "not recorded")}</div><div class="t">{esc(fr.description)}</div></div>',
                unsafe_allow_html=True)
    telemetry: dict[str, Any] = {}
    if isinstance(fr.telemetry_json, str) and fr.telemetry_json:
        try:
            telemetry = json.loads(fr.telemetry_json)
        except json.JSONDecodeError:
            st.caption("Telemetry could not be parsed.")
    shown = {k: v for k, v in telemetry.items() if v is not None}
    if shown:
        for col, (k, v) in zip(st.columns(min(len(shown), 6)), list(shown.items())[:6]):
            col.metric(k, v)
        extra = {k: v for k, v in list(shown.items())[6:]}
        if extra:
            st.json(extra)
    else:
        st.caption("No telemetry stored for this frame.")
    params = (fr.scenario_id, int(fr.frame_id))
    obs = q("""SELECT entity_id, zone, evidence FROM entity_observations
               WHERE scenario_id = ? AND frame_id = ?""", params)
    if not obs.empty:
        st.markdown("**Entities observed in this frame**")
        st.dataframe(obs, hide_index=True)
    fa = q("""SELECT lower(severity) AS severity, rule_id, title, recommended_action
              FROM alerts WHERE scenario_id = ? AND frame_id = ?""", params)
    if not fa.empty:
        st.markdown("**Alerts raised on this frame**")
        st.dataframe(fa, hide_index=True)


def render_system() -> None:
    status = db_status()
    st.subheader("Configuration and database")
    st.markdown(
        f'<div class="panel"><div class="k">Database</div><div class="t">{esc(st.session_state.db_path)} '
        f'({esc(status["state"])})</div>'
        f'<div class="k">Scenario directory</div><div class="t">{esc(st.session_state.scenario_dir)}</div>'
        f'<div class="k">Property configuration</div><div class="t">{esc(st.session_state.config_path)}</div>'
        f'<div class="k">Status</div><div class="t">{esc(status["detail"])}</div></div>',
        unsafe_allow_html=True)
    if status["counts"]:
        st.dataframe(pd.DataFrame({"table": list(status["counts"]),
                                   "rows": list(status["counts"].values())}), hide_index=True)
    analysis = st.session_state.analysis
    if analysis["status"] != "idle":
        st.markdown(f"**Last analysis ({analysis['status']}, {analysis['time']:%Y-%m-%d %H:%M:%S}):** "
                    f"{analysis['message']}")
    config, error = load_config()
    st.subheader("Configured rules")
    if config is None:
        st.warning(f"Property configuration could not be loaded: {error}")
    else:
        rules = pd.DataFrame(config.get("rules", []))
        if not rules.empty:
            rules["status"] = rules["id"].map(
                lambda r: "Implemented" if r in IMPLEMENTED_RULES else "Not implemented")
            st.dataframe(rules, hide_index=True)
            st.caption(f"{int((rules.status == 'Implemented').sum())} of {len(rules)} "
                       "configured rules are implemented in the rule engine.")
    st.subheader("About this prototype")
    st.markdown(
        '<div class="note">AERIS is a scenario-based prototype. It processes structured JSON '
        "scenarios containing text descriptions of drone observations, applies contextual "
        "text-based entity tracking and three deterministic rules (R-LOITER, R-TAMPER, "
        "R-REPEAT-VEHICLE), and stores results in SQLite. It does <b>not</b> process live "
        "video, perform computer vision, or recognise visual identities. Scenario timestamps "
        "do not represent the current time. Only <code>*.json</code> files in the scenario "
        "directory are processed; <code>.jsonl</code> files are not loaded by the current "
        "pipeline.</div>", unsafe_allow_html=True)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main() -> None:
    init_state()
    st.markdown(CSS, unsafe_allow_html=True)
    section = render_sidebar()
    render_header()
    st.divider()
    {"Overview": render_overview, "Security Analytics": render_analytics,
     "Incident Register": render_incidents, "Entity Intelligence": render_entities,
     "Frame Explorer": render_frames, "System Information": render_system}[section]()


main()
