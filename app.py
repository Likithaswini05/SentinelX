
from flask import Flask, render_template, Response
from pathlib import Path
import json
import csv
import io
import os

from detector import analyze_events
from ml_detector import detect_anomalies

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
EVENTS_FILE = DATA_DIR / "events.json"
LIVE_FILE = DATA_DIR / "live_events.jsonl"


def load_events():
    events = []

    if EVENTS_FILE.exists():
        with open(EVENTS_FILE, encoding="utf-8") as file:
            events.extend(json.load(file))

    if LIVE_FILE.exists():
        with open(LIVE_FILE, encoding="utf-8") as file:
            for line in file:
                if line.strip():
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

    return events


def get_mitre_mapping(alert):
    return {
        "technique": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access"
    }


@app.route("/")
def dashboard():
    events = load_events()
    alerts = analyze_events(events)

    for alert in alerts:
        alert["mitre"] = get_mitre_mapping(alert)

    ml_alerts, ml_message = detect_anomalies(events)

    return render_template(
        "index.html",
        events=events,
        alerts=alerts,
        total=len(events),
        high=sum(a["severity"] == "HIGH" for a in alerts),
        ml_alerts=ml_alerts,
        ml_message=ml_message
    )


@app.route("/report")
def download_report():
    alerts = analyze_events(load_events())

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Source IP",
        "Failed Attempts",
        "Severity",
        "Risk Score",
        "MITRE ID",
        "Technique",
        "Tactic",
        "Recommendation"
    ])

    for alert in alerts:
        mitre = get_mitre_mapping(alert)

        writer.writerow([
            alert["source_ip"],
            alert["failed_attempts"],
            alert["severity"],
            alert["risk_score"],
            mitre["technique"],
            mitre["name"],
            mitre["tactic"],
            alert["recommendation"]
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
                "attachment; filename=sentinelx_incident_report.csv"
        }
    )


@app.route("/health")
def health():
    return {"status": "ok"}, 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
