# AERIS: Drone Security Analyst
## Live Demo

**AERIS Dashboard:** [Open Live Application](https://atharva-kadam-flytbase-drone-security-agent.streamlit.app/)

The application is deployed using Streamlit Community Cloud.
**See the site. Understand the signal.**

AERIS is a prototype drone security analysis system that processes simulated drone observation data, tracks entities across recorded frames, identifies potentially suspicious activities, and generates evidence-based security alerts.

The project demonstrates an end-to-end security analysis pipeline with a SQLite database and an interactive Streamlit dashboard.

## 1. Project Overview

Security teams need a way to review drone observations, identify unusual activity, and investigate incidents efficiently.

AERIS addresses this through a structured processing pipeline:

1. Load and validate simulated drone scenario data.
2. Extract and track entities across recorded observations.
3. Evaluate observations using deterministic security rules.
4. Generate alerts with supporting evidence.
5. Store scenarios, observations, entities, and alerts in SQLite.
6. Display the analysis through an interactive dashboard.

## 2. Key Features

- **Scenario Ingestion:** Loads and validates structured JSON scenario data.
- **Entity Tracking:** Maintains scenario-scoped entity identities across observations using contextual descriptions.
- **Security Rule Engine:** Detects suspicious loitering, potential property tampering, and repeated vehicle appearances.
- **Evidence-Based Alerts:** Records alert severity, timestamps, frame references, zones, evidence, and recommended actions.
- **SQLite Storage:** Persists processed scenarios, frames, entities, observations, and alerts.
- **AERIS Dashboard:** Provides security metrics, alert analysis, entity intelligence, incident details, and frame exploration.
- **Scenario Analysis:** Allows users to process available scenarios through the dashboard.

## 3. System Architecture

```text
       Simulated Drone Scenarios
             (JSON Files)
                  |
                  v
          Scenario Ingestion
          & Data Validation
                  |
                  v
           Entity Tracking
                  |
                  v
          Security Rule Engine
                  |
                  v
          Alert Generation
                  |
                  v
             SQLite DB
                  |
          +-------+-------+
          |               |
          v               v
     Streamlit       Stored Evidence
     Dashboard       & Event History
```

## 4. Implemented Security Rules

| Rule ID | Detection | Severity |
|---|---|---|
| R-LOITER | Identifies suspicious loitering activity based on configured conditions | High |
| R-TAMPER | Identifies suspicious interactions with gates or property | Critical |
| R-REPEAT-VEHICLE | Identifies repeated appearances of tracked vehicles | Low |

The prototype currently implements these three detection rules. Other rules present in the property configuration are not treated as implemented detections.

## 5. Project Structure

```text
FlytBase-Drone-Security-Agent/
│
├── app.py
├── generate_scenarios.py
├── requirements.txt
├── README.md
│
├── scenario_inputs/
│   ├── property_config.json
│   ├── S03_midnight_loitering.json
│   ├── S18_HERO_full_day.json
│   └── scale_test_24h.jsonl
│
├── src/
│   ├── __init__.py
│   ├── ingestion.py
│   ├── entities.py
│   ├── security_rules.py
│   ├── database.py
│   └── pipeline.py
│
├── tests/
│   ├── __init__.py
│   ├── test_ingestion.py
│   ├── test_entities.py
│   ├── test_security_rules.py
│   ├── test_database.py
│   └── test_pipeline.py
│
└── docs/
```

## 6. Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12 | Core application and processing logic |
| Pydantic | Input validation and data modelling |
| SQLite | Persistent event and alert storage |
| Streamlit | Interactive dashboard |
| Pandas | Data handling and dashboard analysis |
| Pytest | Automated testing |
| uv | Python environment and dependency management |

## 7. Installation and Setup

### Prerequisites

- Python 3.12
- uv package manager
- Git

### Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd FlytBase-Drone-Security-Agent
```

### Create and activate a virtual environment

**Windows PowerShell:**

```powershell
uv venv
.venv\Scripts\Activate.ps1
```

### Install dependencies

```powershell
uv pip install -r requirements.txt
```

## 8. Running the Application

Start the AERIS dashboard:

```powershell
uv run streamlit run app.py
```

Open the local URL displayed in the terminal.

From the dashboard, select the available scenario and use the scenario analysis control to execute the processing pipeline.

The application stores its analysis results in:

```text
data/security_events.db
```

The database is created when the processing pipeline initializes it.

## 9. Running Tests

Execute the automated test suite:

```powershell
uv run pytest -v
```

The tests cover:

- Scenario ingestion and validation
- Entity extraction and tracking
- Security rule evaluation
- Database operations
- End-to-end pipeline processing

## 10. Current Scope and Limitations

AERIS is a simulated-data prototype intended to demonstrate the architecture and reasoning workflow of a drone security analyst.

Current limitations:

- Processes structured, simulated JSON observations rather than live drone video.
- Entity tracking uses contextual text descriptions, not visual object recognition or biometric identification.
- Security alerts are generated using deterministic rules.
- Only three security detection rules are currently implemented.
- No live drone connection, real-time video streaming, or production deployment integration is implemented.

These limitations are intentional and define the current prototype scope.

## 11. Future Improvements

Potential future enhancements include:

- Integration with live drone telemetry and video streams.
- Computer vision-based object detection and tracking.
- Natural-language investigation and evidence Q&A.
- Additional configurable security detection rules.
- Real-time alert notifications and operational integrations.

---

**AERIS | Drone Security Analyst**

*See the site. Understand the signal.*