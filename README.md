# SentinelX — ML-Assisted Cyber Threat Detection & Explainable Investigation Prototype

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Render-0284c7?style=for-the-badge)](https://sentinelx-pyks.onrender.com)

> **Live Demo:** [Open SentinelX SOC Dashboard](https://sentinelx-pyks.onrender.com)  
> **Repository:** [github.com/Likithaswini05/SentinelX](https://github.com/Likithaswini05/SentinelX)

---

## Project Overview

**SentinelX** is a Python and Flask-based Security Operations Center (SOC) threat detection and explainable investigation prototype. It analyzes authentication telemetry from baseline JSON datasets and validated live JSON ingestion, correlates multi-source suspicious patterns using deterministic behavioral rules and `scikit-learn` Isolation Forest anomaly detection, maps behaviors to MITRE ATT&CK techniques, and reconstructs evidence-backed incident timelines with actionable containment playbooks.

---

## Real-World Problem Statement

Small-to-midsize engineering teams, educational institutions, and early-stage SOC analysts face two recurring challenges with traditional security monitoring:

1. **Alert Fatigue Without Context:** Basic log monitors emit isolated, flat alerts (e.g., *"5 failed logins from IP X"*) without correlating whether those failures were followed by a successful compromise, whether the same account is being probed by multiple IPs, or which remediation step matters most.
2. **Opaque Black-Box ML Alerts:** Many AI security demos either fabricate scores or output an unexplainable anomaly flag, leaving analysts unable to trust why an IP was flagged or how to respond.

---

## Proposed Solution

SentinelX bridges rule-based detection, explainable unsupervised machine learning, and automated incident correlation in a lightweight, self-hostable platform:

- **Multi-Rule Behavioral Detection:** Configurable sliding time-window detection (`SENTINELX_BRUTE_FORCE_WINDOW_MINUTES`, default 15 minutes) for brute-force guessing, post-failure credential compromise, horizontal password spraying, and distributed multi-IP account targeting.
- **Explainable Isolation Forest ML:** Evaluates 6 standardized per-IP behavioral features (`total_events`, `failed_logins`, `failure_ratio`, `unique_users`, `post_failure_success`, `events_per_minute`) with minimum-sample safeguards (`>= 5` unique IPs and `>= 6` events) and human-readable feature deviations.
- **Explainable Threat Investigation Engine:** Automatically groups related rule alerts, ML outliers, and cross-IP logs into numbered incidents (`INC-001`, `INC-002`, ...) with evidence chains, chronological attack sequences, and containment playbooks.

---

## Key Features

- **Structured Log Ingestion & Provenance Tracking:** Accepts validated JSON events via `POST /api/ingest` or `simulate_event.py`, strictly distinguishing `synthetic_sample`, `simulated`, and `ingested_external` origins.
- **0–100 Weighted Risk Scoring Engine:** Classifies alerts into `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL` tiers with transparent per-factor point breakdowns.
- **MITRE ATT&CK Mapping:** Maps supported behaviors to verified techniques (`T1110`, `T1110.001`, `T1110.003`, `T1078`) with observed evidence and reference links; isolated single-event warnings below threshold are left unmapped rather than forced into unsupported techniques.
- **Explainable Threat Investigation Panel:** Interactive split-pane SOC triage view showing corroborating signals, observed attack progression, event chains, and containment checklists.
- **Interactive SOC Dashboard:** Dark-mode console featuring KPI cards, SVG authentication timeline charts, severity distribution bars, live search/filtering, and non-disruptive polling via `/api/dashboard-data`.
- **CSV Incident Reporting:** Downloadable `/report` export with spreadsheet formula-injection sanitization.
- **Security Hardening:** Strict Content-Security-Policy (no inline scripts/styles), IP/username/timestamp validation, 1 MB payload cap, and environment-based configuration.

---

## Architecture

```
+-------------------------------------------------------------------+
|                   Log Sources & Ingestion Layer                   |
|  - data/events.json (Synthetic Baseline)                          |
|  - POST /api/ingest & simulate_event.py -> data/live_events.jsonl |
|  - Strict Schema, IP, Username & Timestamp Validation             |
+---------------------------------+---------------------------------+
                                  |
          +-----------------------+-----------------------+
          v                                               v
+-------------------------------+       +-----------------------------------+
|   Rule & Risk Engine          |       |   ML Anomaly Engine               |
|   (detector.py)               |       |   (ml_detector.py)                |
| - Brute Force / Spray         |       | - StandardScaler + IsolationForest|
| - Post-Failure Compromise     |       | - 6 Behavioral Features per IP    |
| - 0-100 Risk Breakdown        |       | - Feature-Level Explanations      |
| - MITRE ATT&CK Mapping        |       +-----------------+-----------------+
+---------------+---------------+                         |
                +-------------------+---------------------+
                                    v
             +---------------------------------------------+
             | Explainable Threat Investigation Engine     |
             | (investigator.py)                           |
             | - Correlates Rules + ML + Cross-IP Events   |
             | - Builds Evidence Chain & Attack Sequence   |
             | - Generates Containment Playbooks           |
             +----------------------+----------------------+
                                    |
          +-------------------------+-------------------------+
          v                                                   v
+-------------------------------+           +-------------------------------+
| Interactive SOC Dashboard     |           | CSV Incident Report Export    |
| (templates/index.html +       |           | (GET /report)                 |
|  static/js/dashboard.js)      |           | - Formula-Injection Sanitized |
+-------------------------------+           +-------------------------------+
```

---

## Technology Stack

- **Backend:** Python 3.11+, Flask 3.x, Gunicorn
- **Machine Learning:** Scikit-learn (`IsolationForest`, `StandardScaler`), NumPy
- **Frontend:** HTML5, CSS3, Vanilla JavaScript, Inline SVG Charts
- **Data & Reporting:** JSON / JSONL event storage, sanitized CSV exports
- **Testing:** Python `unittest` (`tests/test_sentinelx.py`)

---

## Installation & Local Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Likithaswini05/SentinelX.git
   cd SentinelX
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # macOS/Linux:
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **(Optional) Configure environment variables:**
   Copy `.env.example` to `.env` (or export variables in your shell):
   - `PORT` (default `5000`)
   - `SENTINELX_ENV` (default `prototype`)
   - `SENTINELX_SECRET_KEY` (set a strong random key in production)

5. **Run the application:**
   ```bash
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

6. **Run the test suite:**
   ```bash
   python -m unittest discover -s tests -v
   ```

7. **Simulate an event via CLI (optional):**
   ```bash
   python simulate_event.py
   ```

---

## Render Deployment

SentinelX is compatible with Render Web Services:
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `gunicorn app:app`
- **Health Check Path:** `/health`

---

## Screenshots

> Add screenshots of the updated SOC Dashboard here after capturing from your running instance:
> - Overview KPIs, Severity Distribution & Authentication Activity Chart
> - Explainable Threat Investigation Engine (`INC-001` Evidence Chain & Playbook)
> - ML Anomaly Detection & Structured JSON Ingestion Modal

---

## Limitations

- **Prototype Scope:** Baseline data in `data/events.json` is synthetic; `data/live_events.jsonl` stores simulated or manually ingested JSON events and resets on ephemeral cloud filesystems (such as Render free tier) upon redeploy.
- **Authentication Telemetry Only:** Current schema analyzes authentication logs (`timestamp`, `source_ip`, `event_type`, `username`); it does not inspect host process trees, network packets, or post-login endpoint telemetry.
- **Analytical Hypotheses:** MITRE ATT&CK mappings and Isolation Forest outliers indicate suspicious patterns requiring human SOC analyst verification, not definitive proof of compromise.

---

## Future Improvements

- Syslog / CEF / Windows Event Log (EVTX) and cloud IAM (AWS CloudTrail / Azure AD) log parsers
- Persistent database storage (PostgreSQL / SQLite) for historical trend baselines
- Role-based authentication and API key protection for `/api/ingest`
- Automated webhook alerting (Slack, Microsoft Teams, or PagerDuty) for `CRITICAL` incidents
