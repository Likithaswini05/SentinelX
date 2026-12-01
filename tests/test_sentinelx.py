"""Automated unit and integration tests for SentinelX."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import app as sentinel_app
from detector import analyze_events, classify_severity, get_mitre_mapping
from ingestion import is_documentation_ip, sanitize_csv_cell, validate_event_payload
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
        self.assertNotIn("Credential Access", alert["mitre"]["tactic"])
        self.assertIn("Initial Access", alert["mitre"]["tactic"])
        self.assertIn("Defense Evasion", alert["mitre"]["tactic"])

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

    def test_two_users_do_not_trigger_password_spray(self):
        events = [
            {
                "timestamp": "2026-11-01T11:00:00+00:00",
                "source_ip": "198.51.100.98",
                "event_type": "failed_login",
                "username": "alice",
            },
            {
                "timestamp": "2026-11-01T11:01:00+00:00",
                "source_ip": "198.51.100.98",
                "event_type": "failed_login",
                "username": "bob",
            },
        ]
        alerts = analyze_events(events, window_minutes=15, spray_threshold=3)
        self.assertFalse(any(a["rule_type"] == "password_spray" for a in alerts))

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

    def test_ml_normal_traffic_produces_zero_anomalies(self):
        normal_events = [
            {
                "timestamp": f"2026-11-01T08:0{i}:00+00:00",
                "source_ip": f"198.51.100.{10 + i}",
                "event_type": "successful_login",
                "username": f"staff{i}",
            }
            for i in range(7)
        ]
        results, msg = detect_anomalies(normal_events)
        self.assertEqual(results, [])
        self.assertIn("no statistical anomalies", msg.lower())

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

        alerts = analyze_events(all_events)
        run_with_rules, _ = detect_anomalies(all_events, rule_alerts=alerts)
        confirmed = [item for item in run_with_rules if item["status"] == "Confirmed Anomaly"]
        self.assertEqual([b["source_ip"] for b in confirmed], ["203.0.113.200"])
        self.assertIn("Corroborated by rule detection", confirmed[0]["corroboration"])
        self.assertTrue(len(confirmed[0]["explanation"]) > 10)
        self.assertEqual(len(confirmed[0]["feature_contributions"]), 6)

        # Without rule corroboration, a multi-event outlier is labeled ML Anomaly Candidate
        candidates = [item for item in run1 if item["status"] == "ML Anomaly Candidate"]
        self.assertEqual([c["source_ip"] for c in candidates], ["203.0.113.200"])

        incidents = correlate_incidents(all_events, alerts, run_with_rules)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["incident_id"], "INC-001")
        self.assertTrue(len(incidents[0]["risk_breakdown"]) >= 2)
        self.assertEqual(
            min(100, sum(f["points"] for f in incidents[0]["risk_breakdown"])),
            incidents[0]["risk_score"],
        )
        self.assertTrue(len(incidents[0]["rule_evidence"]) >= 1)
        self.assertTrue(len(incidents[0]["ml_evidence"]) >= 1)
        self.assertIn("not proven compromise", incidents[0]["confidence_reason"].lower())
        self.assertEqual(alerts[0]["incident_id"], "INC-001")
        self.assertEqual(run_with_rules[0]["incident_id"], "INC-001")
        self.assertIn("Isolation Forest ML", incidents[0]["signals"])
        self.assertTrue(len(incidents[0]["playbook"]) >= 2)

    def test_long_duration_separated_events_not_combined_into_one_incident(self):
        # Reproduce the 5-day gap bug: 203.0.113.10 on Oct 26 vs 192.0.2.55 on Oct 31
        events = [
            {
                "timestamp": f"2026-10-26T09:0{i}:00+00:00",
                "source_ip": "203.0.113.10",
                "event_type": "failed_login",
                "username": "admin",
            }
            for i in range(5)
        ] + [
            {
                "timestamp": "2026-10-26T09:05:00+00:00",
                "source_ip": "203.0.113.10",
                "event_type": "successful_login",
                "username": "admin",
            },
            {
                "timestamp": "2026-10-31T12:25:29+00:00",
                "source_ip": "192.0.2.55",
                "event_type": "failed_login",
                "username": "admin",
            },
        ]
        alerts = analyze_events(events, window_minutes=15)
        # Should NOT create a false distributed targeted_account alert across 5 days
        self.assertFalse(any(a["rule_type"] == "targeted_account" for a in alerts))
        incidents = correlate_incidents(events, alerts, [], correlation_window_minutes=60)
        self.assertEqual(len(incidents), 2)
        self.assertEqual(incidents[0]["duration"], "5m 0s")
        self.assertEqual(incidents[1]["duration"], "0s")

    def test_unrelated_ips_and_users_stay_separate_incidents(self):
        events = [
            {
                "timestamp": f"2026-11-01T10:0{i}:00+00:00",
                "source_ip": "203.0.113.11",
                "event_type": "failed_login",
                "username": "ops1",
            }
            for i in range(4)
        ] + [
            {
                "timestamp": f"2026-11-01T10:0{i}:00+00:00",
                "source_ip": "198.51.100.44",
                "event_type": "failed_login",
                "username": "ops2",
            }
            for i in range(4)
        ]
        alerts = analyze_events(events, window_minutes=15)
        incidents = correlate_incidents(events, alerts, [], correlation_window_minutes=60)
        self.assertEqual(len(incidents), 2)
        self.assertEqual(incidents[0]["source_ips"], ["203.0.113.11"])
        self.assertEqual(incidents[1]["source_ips"], ["198.51.100.44"])

    def test_multiple_ips_within_window_correlate_as_distributed_targeting(self):
        events = [
            {
                "timestamp": "2026-11-01T10:00:00+00:00",
                "source_ip": "203.0.113.11",
                "event_type": "failed_login",
                "username": "admin",
            },
            {
                "timestamp": "2026-11-01T10:02:00+00:00",
                "source_ip": "203.0.113.11",
                "event_type": "failed_login",
                "username": "admin",
            },
            {
                "timestamp": "2026-11-01T10:03:00+00:00",
                "source_ip": "203.0.113.11",
                "event_type": "failed_login",
                "username": "admin",
            },
            {
                "timestamp": "2026-11-01T10:04:00+00:00",
                "source_ip": "198.51.100.44",
                "event_type": "failed_login",
                "username": "admin",
            },
        ]
        alerts = analyze_events(events, window_minutes=15)
        self.assertTrue(any(a["rule_type"] == "targeted_account" for a in alerts))
        incidents = correlate_incidents(events, alerts, [], correlation_window_minutes=60)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["source_ips"], ["198.51.100.44", "203.0.113.11"])
        self.assertEqual(incidents[0]["duration"], "4m 0s")

    def test_documentation_ip_identification(self):
        self.assertTrue(is_documentation_ip("192.0.2.55"))
        self.assertTrue(is_documentation_ip("198.51.100.30"))
        self.assertTrue(is_documentation_ip("203.0.113.10"))
        self.assertTrue(is_documentation_ip("2001:db8::1"))
        self.assertFalse(is_documentation_ip("8.8.8.8"))

    def test_same_ip_spread_across_five_days_uses_detection_window_not_overall_span(self):
        # Same IP has unrelated events on Day 1 and Day 3, plus 3 failures in a 15m window on Day 5
        events = [
            {
                "timestamp": "2026-10-20T08:00:00+00:00",
                "source_ip": "203.0.113.99",
                "event_type": "successful_login",
                "username": "alice",
            },
            {
                "timestamp": "2026-10-22T14:00:00+00:00",
                "source_ip": "203.0.113.99",
                "event_type": "failed_login",
                "username": "alice",
            },
            {
                "timestamp": "2026-10-25T10:00:00+00:00",
                "source_ip": "203.0.113.99",
                "event_type": "failed_login",
                "username": "deploy",
            },
            {
                "timestamp": "2026-10-25T10:02:00+00:00",
                "source_ip": "203.0.113.99",
                "event_type": "failed_login",
                "username": "deploy",
            },
            {
                "timestamp": "2026-10-25T10:04:00+00:00",
                "source_ip": "203.0.113.99",
                "event_type": "failed_login",
                "username": "deploy",
            },
        ]
        alerts = analyze_events(events, window_minutes=15, failed_threshold=3)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["detection_window_first_seen"], "2026-10-25T10:00:00+00:00")
        self.assertEqual(alert["detection_window_last_seen"], "2026-10-25T10:04:00+00:00")
        self.assertEqual(alert["overall_first_seen"], "2026-10-20T08:00:00+00:00")
        self.assertEqual(alert["overall_last_seen"], "2026-10-25T10:04:00+00:00")
        self.assertEqual(alert["triggered_timestamps"], [
            "2026-10-25T10:00:00+00:00",
            "2026-10-25T10:02:00+00:00",
            "2026-10-25T10:04:00+00:00",
        ])

        incidents = correlate_incidents(events, alerts, [], correlation_window_minutes=60)
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc["detection_duration"], "4m 0s")
        self.assertEqual(inc["overall_duration"], "5d 2h")
        self.assertEqual(inc["event_count"], 3)
        self.assertEqual(inc["overall_event_count"], 5)
        timeline_ts = [e["timestamp"] for e in inc["timeline"]]
        self.assertNotIn("2026-10-20T08:00:00+00:00", timeline_ts)
        self.assertNotIn("2026-10-22T14:00:00+00:00", timeline_ts)
        self.assertEqual(timeline_ts, alert["triggered_timestamps"])

    def test_unrelated_same_ip_event_minutes_outside_compromise_window_excluded(self):
        # Same IP has an unrelated normal login 30m before a 15m brute-force + success burst
        events = [
            {
                "timestamp": "2026-11-01T08:25:00+00:00",
                "source_ip": "203.0.113.70",
                "event_type": "successful_login",
                "username": "bob",
            },
            {
                "timestamp": "2026-11-01T09:00:00+00:00",
                "source_ip": "203.0.113.70",
                "event_type": "failed_login",
                "username": "admin",
            },
            {
                "timestamp": "2026-11-01T09:02:00+00:00",
                "source_ip": "203.0.113.70",
                "event_type": "failed_login",
                "username": "admin",
            },
            {
                "timestamp": "2026-11-01T09:04:00+00:00",
                "source_ip": "203.0.113.70",
                "event_type": "successful_login",
                "username": "admin",
            },
        ]
        alerts = analyze_events(events, window_minutes=15)
        incidents = correlate_incidents(events, alerts, [], correlation_window_minutes=60)
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc["detection_duration"], "4m 0s")
        self.assertEqual(inc["overall_duration"], "39m 0s")
        self.assertEqual(inc["event_count"], 3)
        self.assertNotIn("bob", [e["username"] for e in inc["timeline"]])

    def test_failures_in_15m_followed_by_unrelated_event_days_later(self):
        # 3 failures in 15m on Day 1, then an unrelated event 4 days later on Day 5
        events = [
            {
                "timestamp": "2026-10-20T10:00:00+00:00",
                "source_ip": "203.0.113.80",
                "event_type": "failed_login",
                "username": "ops",
            },
            {
                "timestamp": "2026-10-20T10:03:00+00:00",
                "source_ip": "203.0.113.80",
                "event_type": "failed_login",
                "username": "ops",
            },
            {
                "timestamp": "2026-10-20T10:06:00+00:00",
                "source_ip": "203.0.113.80",
                "event_type": "failed_login",
                "username": "ops",
            },
            {
                "timestamp": "2026-10-24T18:30:00+00:00",
                "source_ip": "203.0.113.80",
                "event_type": "successful_login",
                "username": "ops",
            },
        ]
        alerts = analyze_events(events, window_minutes=15, failed_threshold=3)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        # Must trigger brute_force (not compromise_after_failures across 4 days)
        self.assertEqual(alert["rule_type"], "brute_force")
        self.assertEqual(alert["detection_window_first_seen"], "2026-10-20T10:00:00+00:00")
        self.assertEqual(alert["detection_window_last_seen"], "2026-10-20T10:06:00+00:00")
        self.assertEqual(alert["overall_first_seen"], "2026-10-20T10:00:00+00:00")
        self.assertEqual(alert["overall_last_seen"], "2026-10-24T18:30:00+00:00")

        incidents = correlate_incidents(events, alerts, [], correlation_window_minutes=60)
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc["detection_duration"], "6m 0s")
        self.assertEqual(inc["overall_duration"], "4d 8h")
        self.assertEqual(inc["event_count"], 3)
        self.assertNotIn("2026-10-24T18:30:00+00:00", [e["timestamp"] for e in inc["timeline"]])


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
        self.assertIn("ml_confirmed", data)
        self.assertIn("ml_candidates", data)
        self.assertIn("ml_low_volume", data)
        self.assertIn("unique_ip_count", data)
        self.assertEqual(
            data["ml_confirmed"] + data["ml_candidates"] + data["ml_low_volume"],
            len(data["ml_alerts"]),
        )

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
