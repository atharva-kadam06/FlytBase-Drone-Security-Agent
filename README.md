
# FlytBase Drone Security Agent

An AI-assisted drone security monitoring prototype that processes simulated drone patrol observations, identifies security events, applies deterministic security rules, and presents alerts through an interactive dashboard.

## Current Project Scope

- Process simulated drone patrol scenarios.
- Validate incoming frame and telemetry data.
- Identify and track entities from textual observations.
- Detect security events using deterministic rules.
- Store events and alerts in SQLite.
- Provide a dashboard for security monitoring.
- Support natural-language questions about recorded events.

## Important Design Principle

The processing pipeline must not access the `expected` field in scenario files. Expected outcomes are reserved exclusively for testing and evaluation.

## Project Structure

```text
FlytBase-Drone-Security-Agent/
├── scenario_inputs/
├── src/
├── tests/
├── docs/
├── generate_scenarios.py
├── requirements.txt
└── README.md
```

## Setup

```powershell
uv venv
.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt
```
