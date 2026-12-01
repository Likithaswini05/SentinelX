"""Automated unit and integration tests for SentinelX."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import app as sentinel_app
from detector import analyze_events, classify_severity, get_mitre_mapping
from ingestion import sanitize_csv_cell, validate_event_payload
from investigator import correlate_incidents
from ml_detector import detect_anomalies


class DetectorTests(unittest.TestCase):
    def test_normal_activity_produces_no_alerts(self):
        events = [
            {
                "timestamp": f"2026-11-01T10:0{i}:00+00:00",
                "source_ip": f"198.51.100.{10 + i}",
                "event_type": "successful_login",
                "username": f"user{i}",
            }
            for i in range(6)
        ]
        alerts = analyze_events(events)
        self.assertEqual(alerts, [])

    def test_time_window_filters_spread_out_failures(self):
        # 3 failed logins spaced 2 hours apart should NOT trigger a 15-minute brute-force rule
        events = [
            {
                "timestamp": f"2026-11-01T0{i * 2}:00:00+00:00",
                "source_ip": "203.0.113.55",
                "event_type": "failed_login",
                "username": "deploy",
            }
            for i in range(3)
        ]
        alerts = analyze_events(events, window_minutes=15, failed_threshold=3)
        self.assertEqual(alerts, [])

        # With a wider window (300 minutes), the same 3 failures trigger brute_force
        alerts_wide = analyze_events(events, window_minutes=300, failed_threshold=3)
        self.assertEqual(len(alerts_wide), 1)
        self.assertEqual(alerts_wide[0]["rule_type"], "brute_force")

    def test_brute_force_within_window_maps_to_t1110_001_with_reasons(self):
        events = [
            {
                "timestamp": f"2026-11-01T10:0{i}:00+00:00",
                "source_ip": "203.0.113.50",
                "event_type": "failed_login",
                "username": "deploy",
            }
            for i in range(5)
        ]
        alerts = analyze_events(events, window_minutes=15, failed_threshold=3)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["rule_type"], "brute_force")
        self.assertEqual(alert["mitre"]["technique"], "T1110.001")
        self.assertIn("evidence", alert["mitre"])
        self.assertTrue(len(alert["detection_reasons"]) >= 1)
        self.assertEqual(alert["severity"], classify_severity(alert["risk_score"]))

    def test_post_failure_compromise_maps_to_t1078_and_critical(self):
        events = [
            {
                "timestamp": f"2026-11-01T09:0{i}:00+00:00",
                "source_ip": "203.0.113.10",
                "event_type": "failed_login",
                "username": "admin",
            }
            for i in range(5)
        ] + [
            {
                "timestamp": "2026-11-01T09:05:00+00:00",
                "source_ip": "203.0.113.10",
                "event_type": "successful_login",
                "username": "admin",
            }
        ]
        alerts = analyze_events(events)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["rule_type"], "compromise_after_failures")
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertGreaterEqual(alert["risk_score"], 80)
        self.assertEqual(alert["mitre"]["technique"], "T1078")

    def test_password_spraying_maps_to_t1110_003(self):
        users = ["alice", "bob", "charlie", "david"]
        events = [
            {
                "timestamp": f"2026-11-01T11:0{i}:00+00:00",
                "source_ip": "198.51.100.99",
                "event_type": "failed_login",
                "username": u,
            }
            for i, u in enumerate(users)
        ]
        alerts = analyze_events(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_type"], "password_spray")
        self.assertEqual(alerts[0]["mitre"]["technique"], "T1110.003")

    def test_isolated_privileged_failure_not_falsely_mapped_to_mitre(self):
        events = [
            {
                "timestamp": "2026-11-01T11:00:00+00:00",
                "source_ip": "192.0.2.55",
                "event_type": "failed_login",
                "username": "admin",
            }
        ]
        alerts = analyze_events(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_type"], "suspicious_auth_pattern")
        self.assertIsNone(alerts[0]["mitre"])
        self.assertIsNone(get_mitre_mapping({"rule_type": "suspicious_auth_pattern"}))


class MLAndInvestigatorTests(unittest.TestCase):
    def test_insufficient_ips_and_events_handled_safely(self):
        events = [
            {
                "timestamp": "2026-11-01T10:00:00+00:00",
                "source_ip": "198.51.100.1",
                "event_type": "successful_login",
                "username": "user1",
            },
            {
                "timestamp": "2026-11-01T10:01:00+00:00",
                "source_ip": "198.51.100.2",
                "event_type": "failed_login",
                "username": "user2",
            },
        ]
        results, msg = detect_anomalies(events)
        self.assertEqual(results, [])
        self.assertIn("Insufficient", msg)

    def test_ml_repeatable_evaluation_on_synthetic_benchmark(self):
        normal_events = [
            {
                "timestamp": f"2026-11-01T08:{i:02d}:00+00:00",
                "source_ip": f"198.51.100.{20 + i}",
                "event_type": "successful_login",
                "username": f"staff{i}",
            }
            for i in range(15)
        ]
        attack_events = [
            {
                "timestamp": f"2026-11-01T08:2{i}:00+00:00",
                "source_ip": "203.0.113.200",
                "event_type": "failed_login",
                "username": "admin",
            }
            for i in range(6)
        ] + [
            {
                "timestamp": "2026-11-01T08:26:00+00:00",
                "source_ip": "203.0.113.200",
                "event_type": "successful_login",
                "username": "admin",
            }
        ]
        all_events = normal_events + attack_events

        run1, msg1 = detect_anomalies(all_events)
        run2, msg2 = detect_anomalies(all_events)
        self.assertEqual(run1, run2)
        self.assertEqual(msg1, msg2)

        behavioral = [item for item in run1 if item["status"] == "Anomaly"]
        self.assertEqual([b["source_ip"] for b in behavioral], ["203.0.113.200"])
        self.assertTrue(len(behavioral[0]["explanation"]) > 10)

        alerts = analyze_events(all_events)
        incidents = correlate_incidents(all_events, alerts, run1)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["incident_id"], "INC-001")
        self.assertIn("Isolation Forest ML", incidents[0]["signals"])
        self.assertTrue(len(incidents[0]["playbook"]) >= 2)


class IngestionAndFlaskTests(unittest.TestCase):
    def setUp(self):
        self.client = sentinel_app.app.test_client()

    def test_csv_formula_sanitization(self):
        self.assertEqual(sanitize_csv_cell("=CMD()"), "'=CMD()")
        self.assertEqual(sanitize_csv_cell(" =CMD()"), "' =CMD()")
        self.assertEqual(sanitize_csv_cell("+1+1"), "'+1+1")
        self.assertEqual(sanitize_csv_cell("-2+3"), "'-2+3")
        self.assertEqual(sanitize_csv_cell("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(sanitize_csv_cell("normal_text"), "normal_text")

    def test_validation_rejects_bad_inputs(self):
        _, err = validate_event_payload({"source_ip": "999.999.1.1", "event_type": "failed_login", "username": "a"})
        self.assertIn("Invalid IP", err)

        _, err = validate_event_payload({"source_ip": "203.0.113.5", "event_type": "drop_table", "username": "a"})
        self.assertIn("Invalid 'event_type'", err)

        _, err = validate_event_payload({"source_ip": "203.0.113.5", "event_type": "failed_login", "username": "bad user;rm"})
        self.assertIn("username", err)

        _, err = validate_event_payload({"source_ip": "203.0.113.5", "event_type": "failed_login", "username": "alice", "timestamp": "not-a-date"})
        self.assertIn("ISO-8601", err)

    def test_routes_and_security_headers(self):
        r_home = self.client.get("/")
        self.assertEqual(r_home.status_code, 200)
        self.assertEqual(r_home.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r_home.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", r_home.headers.get("Content-Security-Policy", ""))
        self.assertIn(b"Explainable Threat Investigation Engine", r_home.data)

        with self.client.get("/static/css/dashboard.css") as r_css:
            self.assertEqual(r_css.status_code, 200)
        with self.client.get("/static/js/dashboard.js") as r_js:
            self.assertEqual(r_js.status_code, 200)

        r_health = self.client.get("/health")
        self.assertEqual(r_health.status_code, 200)
        self.assertEqual(r_health.get_json(), {"status": "ok"})

        r_api = self.client.get("/api/dashboard-data")
        self.assertEqual(r_api.status_code, 200)
        self.assertEqual(r_api.headers.get("Cache-Control"), "no-store")
        data = r_api.get_json()
        self.assertIn("incidents", data)
        self.assertIn("alerts", data)
        self.assertIn("ml_alerts", data)

        r_405 = self.client.get("/api/ingest")
        self.assertEqual(r_405.status_code, 405)

        r_report = self.client.get("/report")
        self.assertEqual(r_report.status_code, 200)
        self.assertIn("text/csv", r_report.content_type)
        csv_text = r_report.data.decode("utf-8")
        self.assertIn("Alert ID,Rule Name,Source IP", csv_text)
        self.assertIn("203.0.113.10", csv_text)

    def test_malformed_json_files_and_live_polling(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_events = Path(tmpdir) / "events.json"
            bad_events.write_text("{broken json", encoding="utf-8")
            live_file = Path(tmpdir) / "live_events.jsonl"
            live_file.write_text(
                "{malformed line\n"
                + json.dumps({
                    "timestamp": "2026-11-01T12:00:00+00:00",
                    "source_ip": "203.0.113.77",
                    "event_type": "failed_login",
                    "username": "=cmd()",
                    "data_origin": "simulated",
                })
                + "\n",
                encoding="utf-8",
            )
            with patch.object(sentinel_app, "EVENTS_FILE", bad_events), patch.object(sentinel_app, "LIVE_FILE", live_file):
                events = sentinel_app.load_events()
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["data_origin"], "simulated")
                r_home = self.client.get("/")
                self.assertEqual(r_home.status_code, 200)

    def test_ingest_endpoint_prevents_origin_spoofing_and_persists(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_live = Path(tmpdir) / "live_events.jsonl"
            with patch.object(sentinel_app, "LIVE_FILE", tmp_live):
                bad = self.client.post(
                    "/api/ingest",
                    data=json.dumps({"source_ip": "not-an-ip", "event_type": "failed_login", "username": "admin"}),
                    content_type="application/json",
                )
                self.assertEqual(bad.status_code, 400)

                bad_json = self.client.post(
                    "/api/ingest",
                    data="{bad-json",
                    content_type="application/json",
                )
                self.assertEqual(bad_json.status_code, 400)

                good = self.client.post(
                    "/api/ingest",
                    data=json.dumps({
                        "timestamp": "2026-11-01T12:00:00+00:00",
                        "source_ip": "203.0.113.77",
                        "event_type": "failed_login",
                        "username": "secops",
                        "data_origin": "synthetic_sample",
                    }),
                    content_type="application/json",
                )
                self.assertEqual(good.status_code, 201)
                self.assertEqual(good.get_json()["ingested"], 1)
                stored = json.loads(tmp_live.read_text(encoding="utf-8").strip())
                self.assertEqual(stored["data_origin"], "ingested_external")


if __name__ == "__main__":
    unittest.main(verbosity=2)
