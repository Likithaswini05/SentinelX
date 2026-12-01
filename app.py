"""SentinelX Flask application: SOC dashboard, threat analysis APIs, log ingestion, and reporting."""

from collections import Counter
import csv
import io
import json
import os
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

from detector import analyze_events, get_mitre_mapping, parse_timestamp
from ingestion import (
    append_live_events,
    is_documentation_ip,
    sanitize_csv_cell,
    validate_event_payload,
)
from investigator import correlate_incidents
from ml_detector import detect_anomalies

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
EVENTS_FILE = DATA_DIR / "events.json"
LIVE_FILE = DATA_DIR / "live_events.jsonl"


def create_app():
    """Application factory configuring secure defaults and routes."""
    application = Flask(__name__)
    application.config["SECRET_KEY"] = os.environ.get(
        "SENTINELX_SECRET_KEY", os.urandom(32).hex()
    )
    application.config["MAX_CONTENT_LENGTH"] = int(
        os.environ.get("SENTINELX_MAX_UPLOAD_BYTES", 1024 * 1024)
    )
    application.config["JSON_SORT_KEYS"] = False
    application.config["SESSION_COOKIE_HTTPONLY"] = True
    application.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    application.config["SESSION_COOKIE_SECURE"] = (
        os.environ.get("SENTINELX_ENV", "prototype").lower() == "production"
    )

    @application.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if request.path.startswith("/api/") or request.path == "/report":
            response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self';"
        )
        return response

    @application.errorhandler(400)
    def handle_bad_request(_err):
        return jsonify({"status": "error", "error": "Malformed or invalid request."}), 400

    @application.errorhandler(404)
    def handle_not_found(_err):
        if request.path.startswith("/api/"):
            return jsonify({"status": "error", "error": "Endpoint not found."}), 404
        empty = _empty_context()
        return render_template("index.html", dashboard_payload=empty, **empty), 404

    @application.errorhandler(405)
    def handle_method_not_allowed(_err):
        return jsonify({"status": "error", "error": "HTTP method not allowed."}), 405

    @application.errorhandler(413)
    def handle_payload_too_large(_err):
        return jsonify({"status": "error", "error": "Payload exceeds 1 MB limit."}), 413

    @application.errorhandler(500)
    def handle_internal_error(_err):
        if request.path.startswith("/api/"):
            return jsonify({"status": "error", "error": "Internal server error."}), 500
        return "Internal Server Error", 500

    @application.route("/")
    def dashboard():
        payload = build_dashboard_payload()
        return render_template("index.html", dashboard_payload=payload, **payload)

    @application.route("/api/dashboard-data")
    def api_dashboard_data():
        return jsonify(build_dashboard_payload()), 200

    @application.route("/api/incidents")
    def api_incidents():
        payload = build_dashboard_payload()
        return jsonify({
            "count": len(payload["incidents"]),
            "incidents": payload["incidents"],
        }), 200

    @application.route("/api/ingest", methods=["POST"])
    def api_ingest():
        raw_json = request.get_json(silent=True)
        if raw_json is None:
            return jsonify({
                "status": "error",
                "error": "Request body must be valid JSON (Content-Type: application/json).",
            }), 400

        normalized_events, error = validate_event_payload(
            raw_json, default_origin="ingested_external"
        )
        if error:
            return jsonify({"status": "error", "error": error}), 400

        try:
            append_live_events(LIVE_FILE, normalized_events)
        except OSError:
            return jsonify({
                "status": "error",
                "error": "Unable to persist ingested events.",
            }), 500

        return jsonify({
            "status": "ok",
            "ingested": len(normalized_events),
            "events": normalized_events,
        }), 201

    @application.route("/report")
    def download_report():
        events = load_events()
        alerts = analyze_events(events)

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "Alert ID",
            "Rule Name",
            "Source IP",
            "Targeted Users",
            "Failed Attempts",
            "Severity",
            "Risk Score",
            "MITRE ID",
            "Technique",
            "Tactic",
            "Detection Reason",
            "Recommendation",
        ])

        for alert in alerts:
            mitre = alert.get("mitre") or get_mitre_mapping(alert) or {
                "technique": "Unmapped",
                "name": "Insufficient evidence for technique mapping",
                "tactic": "N/A",
            }
            writer.writerow([
                sanitize_csv_cell(alert.get("id", "")),
                sanitize_csv_cell(alert.get("rule_name", "")),
                sanitize_csv_cell(alert.get("source_ip", "")),
                sanitize_csv_cell(", ".join(alert.get("targeted_users", []))),
                sanitize_csv_cell(alert.get("failed_attempts", 0)),
                sanitize_csv_cell(alert.get("severity", "")),
                sanitize_csv_cell(alert.get("risk_score", 0)),
                sanitize_csv_cell(mitre.get("technique", "")),
                sanitize_csv_cell(mitre.get("name", "")),
                sanitize_csv_cell(mitre.get("tactic", "")),
                sanitize_csv_cell("; ".join(alert.get("detection_reasons", [])) or alert.get("summary", "")),
                sanitize_csv_cell(alert.get("recommendation", "")),
            ])

        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={
                "Content-Disposition": "attachment; filename=sentinelx_incident_report.csv"
            },
        )

    @application.route("/health")
    def health():
        return {"status": "ok"}, 200

    return application


def load_events():
    """Load baseline synthetic events and live/ingested events safely with provenance tags."""
    events = []

    if EVENTS_FILE.exists():
        try:
            with open(EVENTS_FILE, encoding="utf-8") as handle:
                loaded = json.load(handle)
                if isinstance(loaded, list):
                    for item in loaded:
                        if isinstance(item, dict):
                            entry = dict(item)
                            entry.setdefault("data_origin", "synthetic_sample")
                            entry["is_doc_ip"] = is_documentation_ip(entry.get("source_ip"))
                            events.append(entry)
        except (OSError, json.JSONDecodeError):
            pass

    if LIVE_FILE.exists():
        try:
            with open(LIVE_FILE, encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(item, dict):
                        entry = dict(item)
                        entry.setdefault("data_origin", "simulated")
                        entry["is_doc_ip"] = is_documentation_ip(entry.get("source_ip"))
                        events.append(entry)
        except OSError:
            pass

    events.sort(
        key=lambda ev: (
            parse_timestamp(ev.get("timestamp")) is None,
            parse_timestamp(ev.get("timestamp")).timestamp()
            if parse_timestamp(ev.get("timestamp"))
            else 0.0,
        ),
        reverse=True,
    )
    return events


def _build_activity_series(events):
    """Aggregate event counts by UTC hour/15-min bucket for visualization."""
    buckets = {}
    for ev in reversed(events):
        ts = parse_timestamp(ev.get("timestamp"))
        label = ts.strftime("%m-%d %H:00") if ts else "Unknown"
        if label not in buckets:
            buckets[label] = {"label": label, "failed": 0, "success": 0}
        if ev.get("event_type") == "failed_login":
            buckets[label]["failed"] += 1
        elif ev.get("event_type") == "successful_login":
            buckets[label]["success"] += 1
    return list(buckets.values())[-12:]


def _empty_context():
    return {
        "events": [],
        "alerts": [],
        "incidents": [],
        "ml_alerts": [],
        "ml_message": "No events loaded.",
        "ml_confirmed": 0,
        "ml_candidates": 0,
        "ml_low_volume": 0,
        "unique_ip_count": 0,
        "total": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "peak_risk": 0,
        "origin_counts": {"synthetic_sample": 0, "simulated": 0, "ingested_external": 0},
        "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        "activity_series": [],
        "environment_mode": os.environ.get("SENTINELX_ENV", "prototype"),
    }


def build_dashboard_payload():
    """Run all detection, ML, and correlation engines and return the dashboard payload."""
    events = load_events()
    alerts = analyze_events(events)
    ml_alerts, ml_message = detect_anomalies(events, rule_alerts=alerts)
    incidents = correlate_incidents(events, alerts, ml_alerts)

    severity_counts = Counter(a["severity"] for a in alerts)
    origin_counts = Counter(ev.get("data_origin", "synthetic_sample") for ev in events)
    ml_counts = Counter(m["status"] for m in ml_alerts)
    unique_ip_count = len({str(ev.get("source_ip") or "").strip() for ev in events if isinstance(ev, dict) and ev.get("source_ip")})
    peak_risk = max((a["risk_score"] for a in alerts), default=0)

    return {
        "events": events,
        "alerts": alerts,
        "incidents": incidents,
        "ml_alerts": ml_alerts,
        "ml_message": ml_message,
        "ml_confirmed": ml_counts.get("Confirmed Anomaly", 0),
        "ml_candidates": ml_counts.get("ML Anomaly Candidate", 0),
        "ml_low_volume": ml_counts.get("Low-Volume Outlier", 0),
        "unique_ip_count": unique_ip_count,
        "total": len(events),
        "critical": severity_counts.get("CRITICAL", 0),
        "high": severity_counts.get("HIGH", 0),
        "medium": severity_counts.get("MEDIUM", 0),
        "low": severity_counts.get("LOW", 0),
        "peak_risk": peak_risk,
        "origin_counts": {
            "synthetic_sample": origin_counts.get("synthetic_sample", 0),
            "simulated": origin_counts.get("simulated", 0),
            "ingested_external": origin_counts.get("ingested_external", 0),
        },
        "severity_counts": {
            "CRITICAL": severity_counts.get("CRITICAL", 0),
            "HIGH": severity_counts.get("HIGH", 0),
            "MEDIUM": severity_counts.get("MEDIUM", 0),
            "LOW": severity_counts.get("LOW", 0),
        },
        "activity_series": _build_activity_series(events),
        "environment_mode": os.environ.get("SENTINELX_ENV", "prototype"),
    }


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
