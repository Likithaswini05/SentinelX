# SentinelX — Security Threat Hunting Platform
## Live Demo

[Open SentinelX Dashboard](https://sentinelx-pyks.onrender.com)
SentinelX is a Python-based security investigation dashboard that analyzes sample authentication logs, identifies repeated failed login attempts, assigns risk scores, and displays security alerts.

## Features

- Security event ingestion from JSON files
- Rule-based failed-login detection
- Risk scoring and severity classification
- Machine-learning anomaly detection using Isolation Forest
- Suggested MITRE ATT&CK technique mapping
- Security event timeline
- Downloadable CSV incident report
- Responsive SOC-style dashboard

## Tech Stack

- Python
- Flask
- Pandas
- Scikit-learn
- HTML and CSS
- JSON

## Installation

1. Clone or download the repository.
2. Open the project folder in a terminal.
3. Create a virtual environment:

   `python -m venv .venv`

4. Install dependencies:

   `.\.venv\Scripts\python.exe -m pip install -r requirements.txt`

5. Start the application:

   `.\.venv\Scripts\python.exe app.py`

6. Open `http://127.0.0.1:5000` in your browser.

## Project Structure

- `app.py` — Flask routes and dashboard
- `detector.py` — Rule-based detection
- `ml_detector.py` — Isolation Forest anomaly analysis
- `data/events.json` — Synthetic sample security events
- `templates/index.html` — Dashboard interface
- `reports/` — Intended location for investigation reports

## Limitations

This is an educational prototype tested with synthetic sample data. ML findings are not proof of malicious activity. MITRE ATT&CK mappings are suggested classifications and require investigation. The application does not currently provide live enterprise log ingestion or production-grade monitoring.

## Future Improvements

- Support for real log formats
- Time-window-based event correlation
- Improved anomaly detection evaluation
- Authentication and access controls
- Automated test coverage
