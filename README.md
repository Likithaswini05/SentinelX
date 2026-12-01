# SentinelX — Explainable ML-Assisted Threat Detection & Incident Investigation Platform

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Render-0284c7?style=for-the-badge)](https://sentinelx-pyks.onrender.com)
[![GitHub Repository](https://img.shields.io/badge/GitHub-Likithaswini05%2FSentinelX-1e293b?style=for-the-badge&logo=github)](https://github.com/Likithaswini05/SentinelX)

> **Live Demo:** [Open SentinelX SOC Dashboard](https://sentinelx-pyks.onrender.com)  
> **Source Code:** [github.com/Likithaswini05/SentinelX](https://github.com/Likithaswini05/SentinelX)

**SentinelX** is a Python and Flask-based Security Operations Center (SOC) threat detection and explainable investigation prototype. It combines configurable time-window behavioral rules, standardized `scikit-learn` Isolation Forest anomaly detection, transparent 0–100 risk scoring, verified MITRE ATT&CK mappings, and evidence-scoped incident correlation in a single analyst-friendly interface.

---

## Table of Contents

- [Cybersecurity Problem & Proposed Solution](#cybersecurity-problem--proposed-solution)
- [Implemented Features](#implemented-features)
- [How the Core Engines Work](#how-the-core-engines-work)
- [System Architecture & Investigation Workflow](#system-architecture--investigation-workflow)
- [Technology Stack](#technology-stack)
- [Installation & Quick Start](#installation--quick-start)
- [Dashboard Screenshots](#dashboard-screenshots)
- [Testing & Verification](#testing--verification)
- [Limitations, Sample Data & Scope](#limitations-sample-data--scope)
- [Future Roadmap](#future-roadmap)

---

## Cybersecurity Problem & Proposed Solution

### The Problem
Small security teams, academic labs, and junior SOC analysts frequently run into three operational bottlenecks with conventional authentication log tools:

1. **Isolated Alert Fatigue:** Simple threshold monitors emit flat alerts (*"5 failed logins from IP X"*) without checking whether failures were followed by a successful login or whether unrelated events days apart were stitched together.
2. **Black-Box Machine Learning:** Many ML prototypes output raw outlier flags or unverified "threat probabilities" without explaining *which* behaviors triggered the model, making analyst triage slow and error-prone.
3. **Forced Threat Attribution:** Basic dashboards often hardcode a single MITRE ATT&CK technique (such as `T1110`) onto every alert regardless of actual observed evidence.

### How SentinelX Solves It
SentinelX pairs deterministic rule-based detection with explainable unsupervised ML and bounded-window incident correlation:

- **Evidence-Scoped Time Windows:** Separates the exact **detection window duration** (default 15-minute sliding window) from an IP's **overall observed activity span**, preventing unrelated historical events from inflating incident durations.
- **Transparent Rules + Explainable ML:** Corroborates rule triggers against a 6-feature standardized `IsolationForest` model, distinguishing **Confirmed Anomalies**, **ML Anomaly Candidates**, and **Low-Volume Outliers**—with baseline median comparisons instead of fabricated accuracy numbers.
- **Actionable Investigation Cases:** Groups correlated alerts, ML findings, and exact triggering events into numbered incidents (`INC-001`, `INC-002`, ...) complete with reproducible risk breakdowns and containment playbooks.

---

## Implemented Features

- **Configurable Time-Window Detection (`detector.py`):** Detects brute-force guessing, post-failure successful login indicators, horizontal password spraying, distributed multi-IP account targeting within the window, and isolated privileged-account failures.
- **Explainable Isolation Forest Engine (`ml_detector.py`):** Analyzes 6 standardized per-IP behavioral features (`StandardScaler` + `IsolationForest`) with minimum-data safeguards (`>= 5` unique IPs, `>= 6` events), zero-variance checks, and per-feature z-score explanations.
- **0–100 Weighted Risk Scoring:** Classifies alerts and incidents into `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL` tiers using a deterministic, inspectable point breakdown.
- **Verified MITRE ATT&CK Mapping:** Maps supported behaviors to `T1110`, `T1110.001`, `T1110.003`, and `T1078` with observed evidence; leaves low-volume single failures unmapped rather than forcing unsupported technique labels.
- **Explainable Threat Investigation Engine (`investigator.py`):** Correlates rule alerts and ML outliers within a configurable correlation cap (default 60 minutes), separates rule evidence from ML evidence, explains confidence tiers (`High`/`Medium`/`Low`), and builds tailored containment playbooks.
- **Validated JSON Log Ingestion (`ingestion.py`, `POST /api/ingest`, `simulate_event.py`):** Validates IPv4/IPv6 syntax, event types, usernames, and ISO-8601 timestamps while preventing origin spoofing and strictly labeling every event as **Sample**, **Simulated**, or **Ingested**.
- **RFC 5737 Documentation IP Labeling:** Automatically tags reserved test ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) as `Doc IP` so synthetic examples are never mistaken for real-world attackers.
- **Hardened SOC Dashboard & Reporting (`app.py`, `templates/`, `static/`):** Dark-mode responsive UI with KPI cards, severity distribution bars, inline SVG authentication timeline chart, filterable Event Explorer (Table & Timeline views), non-reloading 10-second polling (`/api/dashboard-data`), strict CSP (no inline scripts/styles), and formula-injection-sanitized CSV exports (`/report`).

---

## How the Core Engines Work

### 1. Rule-Based Detection Engine (`detector.py`)
Events are normalized to UTC and grouped by source IP and targeted username. A sliding time window (`SENTINELX_BRUTE_FORCE_WINDOW_MINUTES`, default `15`) identifies the densest failure cluster (`_best_window_slice`):
- **Post-Failure Successful Login Indicator:** `>= 2` failed logins followed by a `successful_login` within `window_minutes`.
- **Password Spraying:** Failed attempts across `>= 3` distinct usernames from one IP within `window_minutes` (`SENTINELX_SPRAY_THRESHOLD`).
- **Brute Force:** `>= 3` failed logins from one IP within `window_minutes` (`SENTINELX_BRUTE_FORCE_THRESHOLD`).
- **Distributed Account Targeting:** `>= 2` distinct IPs failing authentication against the same username within `window_minutes`.
- **Privileged Account Failure:** Isolated failures targeting high-value accounts (`admin`, `root`, `administrator`, `sysadmin`, etc.).

Each alert stores `detection_window_first_seen` / `detection_window_last_seen` separately from contextual `overall_first_seen` / `overall_last_seen`.

### 2. Explainable Isolation Forest ML (`ml_detector.py`)
Each source IP is summarized into **6 behavioral features**:
1. `total_events` — total observed events from the IP
2. `failed_logins` — total failed login count
3. `failure_ratio` — proportion of failed logins (`failed / total`)
4. `unique_users` — distinct usernames attempted
5. `post_failure_success` — binary indicator (`1` if a success followed prior failures)
6. `events_per_minute` — burst density across active span

Features are standardized with `StandardScaler` and evaluated by `IsolationForest(n_estimators=150, contamination="auto", random_state=42)`. Negative `decision_function` scores (`< 0`) indicate shorter isolation paths (statistical outliers)—they are **not** attack probabilities or risk scores. Flagged IPs are classified into:
- **Confirmed Anomaly:** Behavioral ML outlier corroborated by a threshold rule alert.
- **ML Anomaly Candidate:** Multi-event statistical outlier without a matching threshold rule.
- **Low-Volume Outlier:** Single-event sparse outlier (`total=1, failed<=1`) flagged due to small-baseline sparsity.

### 3. Risk Scoring Engine
Deterministic 0–100 scoring (`classify_severity`: `LOW` 1–34, `MEDIUM` 35–59, `HIGH` 60–79, `CRITICAL` 80–100) sums explicit factor points (Failed Volume up to +35, Time-Window Burst up to +20, Post-Failure Success +25, Privileged Target +15, Multi-User Spray up to +15, Distributed IPs up to +15, plus +5 ML corroboration bonus in incidents), capped at 100.

### 4. Incident Correlation & Confidence (`investigator.py`)
Alerts sharing an IP or distributed target user within `SENTINELX_CORRELATION_WINDOW_MINUTES` (default `60`) are clustered into incidents. Timelines include **only** events matching `triggered_timestamps`, ensuring unrelated events from the same IP days earlier or later never contaminate attack evidence. Confidence (`High`, `Medium`, `Low`) reflects multi-engine corroboration and explicitly notes that login patterns alone require owner and post-authentication verification before confirming compromise.

### 5. MITRE ATT&CK Mappings

| Rule Type | Technique ID | Technique Name | Tactic(s) |
| :--- | :--- | :--- | :--- |
| `brute_force` | `T1110.001` | Brute Force: Password Guessing | Credential Access |
| `password_spray` | `T1110.003` | Brute Force: Password Spraying | Credential Access |
| `targeted_account` | `T1110` | Brute Force | Credential Access |
| `compromise_after_failures` | `T1078` | Valid Accounts | Initial Access / Persistence / Privilege Escalation / Defense Evasion |
| `suspicious_auth_pattern` | *Unmapped* | *Insufficient evidence for technique attribution* | N/A |

---

## System Architecture & Investigation Workflow

### Architecture Overview

```mermaid
flowchart TD
    A["Baseline Logs (data/events.json)"] --> C["Validation & Provenance Layer (ingestion.py)"]
    B["Live JSON / CLI Input (POST /api/ingest & simulate_event.py)"] --> C
    C -->|"Sample / Simulated / Ingested + RFC 5737 Doc IP Tag"| D["Normalized Event Store (app.py)"]
    D --> E["Time-Window Rule & Risk Engine (detector.py)"]
    D --> F["6-Feature Isolation Forest ML (ml_detector.py)"]
    E -->|"Alerts, 0-100 Factors, MITRE Mappings"| G["Explainable Threat Investigation Engine (investigator.py)"]
    F -->|"Decision Scores & Feature Deviations"| G
    G -->|"Correlated Incidents, Timelines, Playbooks"| H["SOC Web Dashboard & Polling API (/ & /api/dashboard-data)"]
    E -->|"Formula-Sanitized CSV"| I["Incident Report Export (/report)"]
```

### Event-to-Incident Correlation Workflow

```mermaid
sequenceDiagram
    participant Client as "Analyst / Log Source"
    participant API as "Flask App (app.py)"
    participant Rules as "Rule Engine (detector.py)"
    participant ML as "Isolation Forest (ml_detector.py)"
    participant Inv as "Investigator (investigator.py)"

    Client->>API: "POST /api/ingest (JSON event payload)"
    API->>API: "Validate IP, username, event_type, ISO timestamp"
    API-->>Client: "201 Created (persisted to live_events.jsonl)"
    Client->>API: "GET /api/dashboard-data (10s poll or manual)"
    API->>Rules: "Analyze events in sliding time window"
    Rules-->>API: "Alerts + triggered_timestamps + risk_factors + MITRE"
    API->>ML: "Evaluate 6 standardized per-IP features"
    ML-->>API: "Confirmed Anomalies / Candidates / Low-Volume Outliers"
    API->>Inv: "Correlate alerts + ML within bounded window"
    Inv-->>API: "Incidents (separated rule/ML evidence, durations, playbooks)"
    API-->>Client: "JSON payload rendered dynamically in SOC UI"
```

---

## Technology Stack

- **Backend & Server:** Python 3.11+, Flask 3.x, Gunicorn
- **Machine Learning:** Scikit-learn (`IsolationForest`, `StandardScaler`), NumPy
- **Frontend:** HTML5, CSS3 (responsive dark SOC theme), Vanilla JavaScript, Inline SVG charts
- **Data Format & Export:** JSON / JSONL event storage, formula-sanitized CSV exports
- **Testing:** Python `unittest` (`tests/test_sentinelx.py`)

---

## Installation & Quick Start

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Likithaswini05/SentinelX.git
   cd SentinelX
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python -m venv .venv
   ```
   - **Windows PowerShell:**
     ```powershell
     .\.venv\Scripts\Activate.ps1
     ```
   - **macOS / Linux:**
     ```bash
     source .venv/bin/activate
     ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **(Optional) Configure environment variables:**
   Copy [`.env.example`](.env.example) to `.env` or set variables in your shell:
   - `PORT` (default `5000`)
   - `SENTINELX_ENV` (`prototype` or `production`)
   - `SENTINELX_SECRET_KEY` (set a strong random key in production)
   - `SENTINELX_BRUTE_FORCE_WINDOW_MINUTES` (default `15`)
   - `SENTINELX_BRUTE_FORCE_THRESHOLD` (default `3`)
   - `SENTINELX_SPRAY_THRESHOLD` (default `3`)
   - `SENTINELX_CORRELATION_WINDOW_MINUTES` (default `60`)

5. **Start the application:**
   ```bash
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

6. **(Optional) Append a simulated CLI event:**
   ```bash
   python simulate_event.py
   ```

7. **Deploy on Render:**
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app`
   - **Health Check Path:** `/health` (configured with [`Procfile`](Procfile))

---

## Dashboard Screenshots

*No static screenshot image files are currently committed in the repository. You can explore every view interactively on the [Live Demo](https://sentinelx-pyks.onrender.com), or capture screenshots from your local instance (`http://127.0.0.1:5000`) covering:*

1. **SOC Overview & Analytics:** KPI strip, Threat Severity Distribution bars, and Authentication Activity SVG timeline.
2. **Explainable Threat Investigation Engine:** Split-pane incident selector (`INC-001`) showing Detection Window Duration vs. Overall Observed Activity Span, reproducible Risk Score Breakdown, separated Rule & ML Evidence, Attack Sequence, and Containment Playbook.
3. **ML Anomaly Detection & MITRE ATT&CK:** 6-feature standardized Isolation Forest breakdown (`Confirmed Anomaly`, `ML Anomaly Candidate`, `Low-Volume Outlier`) and verified MITRE cards (`T1078`, `T1110.001`, `T1110.003`).
4. **Structured JSON Ingestion & Event Explorer:** `+ Ingest JSON Logs` modal with live validation and `Sample` / `Simulated` / `Ingested` + `Doc IP` provenance badges.

---

## Testing & Verification

Run the automated test suite from the project root:

```bash
python -m unittest discover -s tests -v
```

**Verified Test Result:** `22` tests in [`tests/test_sentinelx.py`](tests/test_sentinelx.py) ran and passed (`Ran 22 tests in 0.731s — OK`), covering:
- **Detector & MITRE (`DetectorTests`):** Normal activity (0 alerts), time-window filtering of spread-out failures, `T1110.001` brute force within window, `T1078` post-failure login indicator (and verifying `Credential Access` is excluded from `T1078` tactics), `T1110.003` password spraying (and 2-user negative test), and unmapped single-event privileged failures.
- **ML & Incident Correlation (`MLAndInvestigatorTests`):** Insufficient-data safeguards (`< 5` IPs / `< 6` events), normal baseline (0 anomalies), repeatable synthetic benchmark with 6 `feature_contributions`, bounded correlation separating multi-day events (e.g., 5-day same-IP tests confirming unrelated Day 1/Day 5 events do not expand detection duration or enter the incident timeline), and RFC 5737 / RFC 3849 documentation IP detection.
- **Ingestion, Security & Flask (`IngestionAndFlaskTests`):** CSV formula injection sanitization, IP/username/timestamp validation rejection, origin-spoofing prevention on `POST /api/ingest`, malformed JSON/JSONL resilience, CSP/security headers, and `/report` CSV downloads.

---

## Limitations, Sample Data & Scope

- **Synthetic Sample Data:** [`data/events.json`](data/events.json) and [`data/live_events.jsonl`](data/live_events.jsonl) use **RFC 5737 documentation-reserved IPv4 addresses** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for demonstration. These are synthetic test addresses, not real-world attackers.
- **Prototype Monitoring Scope:** SentinelX polls a local JSON/JSONL dataset (`data/events.json` and `data/live_events.jsonl`) and accepts structured HTTP JSON payloads via `/api/ingest`. It does **not** connect to enterprise SIEMs, live OS/network agents, or external threat-intelligence feeds.
- **Authentication-Only Telemetry:** The schema (`timestamp`, `source_ip`, `event_type`, `username`) covers login events only; it cannot observe post-login commands, process trees, or lateral movement.
- **No Unverified ML Claims:** Small datasets (`< 20` unique IPs) increase statistical outlier sensitivity. No accuracy, precision, or recall percentage is claimed without labeled production ground truth.
- **Ephemeral Cloud Storage:** On free-tier Render deployments, events appended to `data/live_events.jsonl` reset when the container restarts or redeploys.

---

## Future Roadmap

- Parsers for Syslog, CEF, Windows Event Logs (EVTX), and cloud IAM logs (AWS CloudTrail / Microsoft Entra ID)
- Persistent database storage (PostgreSQL / SQLite) for historical baseline retention
- API key / RBAC authentication for `/api/ingest` and `/report`
- Outbound webhook notifications (Slack, Microsoft Teams, PagerDuty) for `CRITICAL` incidents
