"""Explainable Threat Investigation Engine: correlates bounded-window rules, ML, and timelines."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import os

from detector import DEFAULT_WINDOW_MINUTES, classify_severity, parse_timestamp
from ingestion import is_documentation_ip

DEFAULT_CORRELATION_WINDOW_MINUTES = int(
    os.environ.get("SENTINELX_CORRELATION_WINDOW_MINUTES", 60)
)


def _format_duration(first_ts, last_ts):
    """Return a concise human-readable duration between two UTC datetimes."""
    if not first_ts or not last_ts:
        return "Unknown span"
    seconds = max(0, int((last_ts - first_ts).total_seconds()))
    if seconds < 60:
        return f"{seconds}s"
    minutes, rem_sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {rem_sec}s"
    hours, rem_min = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {rem_min}m"
    days, rem_hr = divmod(hours, 24)
    return f"{days}d {rem_hr}h"


def _event_sort_key(event):
    ts = parse_timestamp(event.get("timestamp"))
    return (ts is None, ts or datetime.min.replace(tzinfo=timezone.utc))


def _alert_time_bounds(alert):
    """Return (start_dt, end_dt) for an alert's detection window, or (None, None)."""
    t1 = parse_timestamp(alert.get("detection_window_first_seen") or alert.get("first_seen"))
    t2 = parse_timestamp(alert.get("detection_window_last_seen") or alert.get("last_seen"))
    if t1 and t2:
        return (min(t1, t2), max(t1, t2))
    if t1:
        return (t1, t1)
    if t2:
        return (t2, t2)
    return (None, None)


def _within_correlation_window(bounds_a, bounds_b, window_minutes):
    """Return True if two alert time spans fall within window_minutes of each other."""
    start_a, end_a = bounds_a
    start_b, end_b = bounds_b
    if not start_a or not start_b:
        return True
    gap = timedelta(minutes=max(1, window_minutes))
    # Intervals overlap or are separated by <= gap
    return (end_a + gap >= start_b) and (end_b + gap >= start_a)


def _calculate_confidence(cluster_alerts, matched_ml):
    """Compute incident confidence level and a transparent explanation."""
    behavioral_ml = [
        m for m in matched_ml
        if m.get("status") in ("Confirmed Anomaly", "ML Anomaly Candidate", "Anomaly")
    ]
    strong_rules = [
        a for a in cluster_alerts
        if a.get("rule_type") in {
            "compromise_after_failures",
            "brute_force",
            "password_spray",
            "targeted_account",
        }
    ]
    has_post_fail_success = any(
        a.get("rule_type") == "compromise_after_failures" for a in cluster_alerts
    )

    if len(strong_rules) >= 2 or (len(strong_rules) >= 1 and len(behavioral_ml) >= 1):
        level = "High"
        reason = (
            f"Corroborated by {len(strong_rules)} behavioral rule(s) and "
            f"{len(behavioral_ml)} Isolation Forest behavioral outlier(s)."
        )
    elif len(strong_rules) == 1:
        level = "Medium"
        reason = (
            "Triggered by a single behavioral detection rule without independent "
            "multi-engine corroboration."
        )
    elif len(behavioral_ml) >= 1:
        level = "Medium"
        reason = (
            "Statistical Isolation Forest outlier only; no threshold rule triggered."
        )
    else:
        level = "Low"
        reason = (
            "Single low-volume privileged failure below brute-force thresholds; "
            "requires baseline verification."
        )

    if has_post_fail_success:
        reason += (
            " Note: observed successful login after failures is a high-priority "
            "compromise indicator, not proven compromise until verified via account owner "
            "and post-authentication logs."
        )

    return level, reason


def _build_attack_sequence(timeline, has_compromise, multi_ip, spray):
    """Derive a strictly log-backed analytical attack sequence from observed events."""
    stages = []
    failed_events = [e for e in timeline if e["event_type"] == "failed_login"]
    success_events = [e for e in timeline if e["event_type"] == "successful_login"]

    if failed_events:
        first_fail = failed_events[0]
        last_fail = failed_events[-1]
        if spray:
            stages.append({
                "stage": "1. Horizontal Credential Probing (Observed)",
                "detail": (
                    f"{len(failed_events)} failed logins distributed across multiple usernames "
                    f"from {first_fail['source_ip']} ({first_fail['timestamp']} to {last_fail['timestamp']})."
                ),
            })
        else:
            stages.append({
                "stage": "1. Repeated Failed Authentications (Observed)",
                "detail": (
                    f"{len(failed_events)} failed login attempt(s) recorded between "
                    f"{first_fail['timestamp']} and {last_fail['timestamp']}."
                ),
            })

    if has_compromise and success_events:
        succ = success_events[0]
        stages.append({
            "stage": "2. Post-Failure Successful Login (Observed Indicator)",
            "detail": (
                f"Account '{succ['username']}' authenticated successfully from {succ['source_ip']} "
                f"at {succ['timestamp']} after prior failed attempts."
            ),
        })

    if multi_ip:
        distinct_ips = sorted({e["source_ip"] for e in failed_events})
        stages.append({
            "stage": "3. Multi-Source Targeting Within Window (Observed)",
            "detail": (
                f"Target account(s) received failed attempts from multiple IPs: "
                f"{', '.join(distinct_ips)}."
            ),
        })

    stages.append({
        "stage": "Next: Post-Auth Telemetry Check (Analyst Action)",
        "detail": (
            "Current log schema covers authentication events only; inspect session, sudo/API, "
            "and host audit logs to confirm whether unauthorized post-login actions occurred."
        ),
    })
    return stages


def _build_playbook(has_compromise, multi_ip, spray, source_ips, targeted_users):
    """Return an ordered investigation and containment playbook."""
    ips_str = ", ".join(source_ips)
    users_str = ", ".join(targeted_users)
    steps = []

    if has_compromise:
        steps.append({
            "phase": "Verification & Containment",
            "action": (
                f"Verify with the owner of '{users_str}' whether the login from {ips_str} was authorized; "
                f"if unrecognized, revoke active sessions and rotate credentials immediately."
            ),
        })
    steps.append({
        "phase": "Network Control",
        "action": f"Apply rate-limiting or temporary firewall/WAF block on {ips_str} if traffic is untrusted.",
    })
    if spray or multi_ip:
        steps.append({
            "phase": "Identity Hardening",
            "action": (
                f"Audit '{users_str}' for MFA enforcement, smart lockout policies, and "
                "restrict administrative access via VPN or IP allowlist."
            ),
        })
    steps.append({
        "phase": "Forensic Triage",
        "action": (
            f"Correlate authentication timestamps for {users_str} against VPN, SSH, "
            "cloud IAM, and application audit logs."
        ),
    })
    return steps


def correlate_incidents(
    events,
    alerts,
    ml_alerts,
    correlation_window_minutes=None,
):
    """Correlate rule alerts, ML anomalies, and bounded-window events into explainable incidents."""
    if not alerts and not ml_alerts:
        return []

    corr_mins = max(
        1,
        int(
            correlation_window_minutes
            if correlation_window_minutes is not None
            else DEFAULT_CORRELATION_WINDOW_MINUTES
        ),
    )
    ml_by_ip = {item["source_ip"]: item for item in ml_alerts}

    n = len(alerts)
    parent = list(range(n))
    bounds = [_alert_time_bounds(a) for a in alerts]

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    # Only correlate alerts when they share an IP or targeted user AND fall within corr_mins
    for i in range(n):
        ips_i = {p.strip() for p in str(alerts[i]["source_ip"]).split(",") if p.strip()}
        users_i = set(alerts[i].get("targeted_users", []))
        for j in range(i + 1, n):
            if not _within_correlation_window(bounds[i], bounds[j], corr_mins):
                continue
            ips_j = {p.strip() for p in str(alerts[j]["source_ip"]).split(",") if p.strip()}
            users_j = set(alerts[j].get("targeted_users", []))
            if ips_i & ips_j:
                union(i, j)
            elif (users_i & users_j) and (
                alerts[i].get("rule_type") == "targeted_account"
                or alerts[j].get("rule_type") == "targeted_account"
            ):
                union(i, j)

    groups = defaultdict(list)
    for idx in range(n):
        groups[find(idx)].append(alerts[idx])

    incidents = []
    covered_ml_ips = set()

    for cluster_alerts in groups.values():
        cluster_ips = sorted({
            ip.strip()
            for alert in cluster_alerts
            for ip in str(alert["source_ip"]).split(",")
            if ip.strip()
        })
        cluster_users = sorted({
            user
            for alert in cluster_alerts
            for user in alert.get("targeted_users", [])
        })

        cluster_bounds = [_alert_time_bounds(a) for a in cluster_alerts]
        valid_starts = [b[0] for b in cluster_bounds if b[0] is not None]
        valid_ends = [b[1] for b in cluster_bounds if b[1] is not None]
        min_ts = min(valid_starts) if valid_starts else None
        max_ts = max(valid_ends) if valid_ends else None

        matched_ml = [ml_by_ip[ip] for ip in cluster_ips if ip in ml_by_ip]
        covered_ml_ips.update(cluster_ips)

        # Collect exact triggered timestamps and target users from detection rules
        triggered_ts_set = {
            ts
            for alert in cluster_alerts
            for ts in alert.get("triggered_timestamps", [])
            if ts
        }
        ip_set = set(cluster_ips)
        user_set = set(cluster_users)

        # Gather overall contextual events for involved IPs (for contextual span only)
        all_ip_events = sorted(
            [
                ev for ev in events
                if isinstance(ev, dict) and str(ev.get("source_ip") or "").strip() in ip_set
            ],
            key=_event_sort_key,
        )

        # Gather ONLY events matching the triggered detection evidence (never unrelated events from the same IP)
        related_events = []
        for ev in all_ip_events:
            ev_ts_str = str(ev.get("timestamp") or "")
            ev_ts = parse_timestamp(ev_ts_str)
            ev_user = str(ev.get("username") or "").strip()
            ev_type = str(ev.get("event_type") or "").strip()

            if triggered_ts_set:
                if ev_ts_str in triggered_ts_set and (ev_user in user_set or ev_type == "failed_login"):
                    related_events.append(ev)
            elif min_ts and max_ts and ev_ts:
                if min_ts <= ev_ts <= max_ts:
                    related_events.append(ev)
            else:
                related_events.append(ev)

        related_events.sort(key=_event_sort_key)

        has_compromise = any(
            a["rule_type"] == "compromise_after_failures" for a in cluster_alerts
        )
        has_spray = any(a["rule_type"] == "password_spray" for a in cluster_alerts)
        multi_ip = len(cluster_ips) >= 2

        max_rule_alert = max(cluster_alerts, key=lambda a: a["risk_score"])
        risk_breakdown = [dict(f) for f in max_rule_alert.get("risk_factors", [])]

        has_behavioral_ml = any(
            m["status"] in ("Confirmed Anomaly", "ML Anomaly Candidate", "Anomaly")
            for m in matched_ml
        )
        ml_boost = 5 if has_behavioral_ml else 0
        if ml_boost:
            risk_breakdown.append({
                "label": "ML Corroboration Bonus",
                "points": ml_boost,
                "detail": "Isolation Forest independently flagged source behavior (+5 pts)",
            })

        risk_raw_total = sum(f["points"] for f in risk_breakdown)
        incident_score = min(100, risk_raw_total)
        severity = classify_severity(incident_score)
        confidence, confidence_reason = _calculate_confidence(cluster_alerts, matched_ml)

        users_label = ", ".join(cluster_users) if cluster_users else "unknown"
        if has_compromise and multi_ip:
            title = f"Multi-Source Brute Force & Post-Failure Login Indicator ({users_label})"
        elif has_compromise:
            title = f"Post-Failure Successful Login Indicator ({users_label})"
        elif has_spray:
            title = f"Password Spraying Activity from {cluster_ips[0]}"
        elif multi_ip:
            title = f"Distributed Failed Logins Targeting {users_label}"
        else:
            title = cluster_alerts[0]["rule_name"]

        mitre_seen = {}
        for alert in cluster_alerts:
            m = alert.get("mitre")
            if m and m.get("technique"):
                mitre_seen[m["technique"]] = m

        # Separate rule-based evidence vs ML evidence, traceable to detection window timestamps/IPs/accounts
        rule_evidence = []
        for alert in cluster_alerts:
            det_start = alert.get("detection_window_first_seen") or alert.get("first_seen", "unknown")
            det_end = alert.get("detection_window_last_seen") or alert.get("last_seen", "unknown")
            rule_evidence.append({
                "rule_name": alert["rule_name"],
                "source_ip": alert["source_ip"],
                "accounts": ", ".join(alert.get("targeted_users", [])),
                "time_range": f"{det_start} to {det_end}",
                "triggered_timestamps": alert.get("triggered_timestamps", []),
                "reasons": alert.get("detection_reasons", [alert.get("summary", "")]),
            })

        ml_evidence = []
        for m in matched_ml:
            ml_evidence.append({
                "source_ip": m["source_ip"],
                "status": m["status"],
                "decision_score": m["score"],
                "score_meaning": (
                    "Negative Isolation Forest decision_function (< 0 indicates statistical outlier; "
                    "not a risk score or attack probability)"
                ),
                "explanation": m["explanation"],
                "corroboration": m.get("corroboration", ""),
            })

        evidence = [
            f"[Rule: {r['rule_name']} | {r['source_ip']} | {r['time_range']}] {'; '.join(r['reasons'])}"
            for r in rule_evidence
        ] + [
            f"[ML {m['status']} | {m['source_ip']} | score={m['decision_score']}] {m['explanation']}"
            for m in ml_evidence
        ]

        seen_failures_by_ip = defaultdict(int)
        timeline = []
        parsed_times = []
        for ev in related_events:
            ip = str(ev.get("source_ip") or "unknown").strip()
            etype = str(ev.get("event_type") or "unknown").strip()
            ts_str = str(ev.get("timestamp") or "unknown")
            ts = parse_timestamp(ts_str)
            if ts:
                parsed_times.append(ts)

            if etype == "failed_login":
                seen_failures_by_ip[ip] += 1
                role = "Initial Failure" if seen_failures_by_ip[ip] == 1 else "Repeated Failure"
            elif etype == "successful_login":
                role = (
                    "Post-Failure Success Indicator"
                    if seen_failures_by_ip[ip] > 0
                    else "Normal Success"
                )
            else:
                role = etype.replace("_", " ").title()

            timeline.append({
                "timestamp": ts_str,
                "source_ip": ip,
                "username": str(ev.get("username") or "unknown").strip(),
                "event_type": etype,
                "data_origin": ev.get("data_origin", "unknown"),
                "is_doc_ip": is_documentation_ip(ip),
                "role": role,
            })

        first_seen = timeline[0]["timestamp"] if timeline else ""
        last_seen = timeline[-1]["timestamp"] if timeline else ""
        detection_duration = _format_duration(
            min(parsed_times) if parsed_times else min_ts,
            max(parsed_times) if parsed_times else max_ts,
        )
        overall_parsed = [parse_timestamp(ev.get("timestamp")) for ev in all_ip_events]
        overall_parsed = [p for p in overall_parsed if p is not None]
        overall_first_seen = (
            str(all_ip_events[0].get("timestamp") or "") if all_ip_events else first_seen
        )
        overall_last_seen = (
            str(all_ip_events[-1].get("timestamp") or "") if all_ip_events else last_seen
        )
        overall_duration = _format_duration(
            min(overall_parsed) if overall_parsed else None,
            max(overall_parsed) if overall_parsed else None,
        )
        detection_win = max(
            (a.get("window_minutes", DEFAULT_WINDOW_MINUTES) for a in cluster_alerts),
            default=DEFAULT_WINDOW_MINUTES,
        )

        signals = ["Rule Detection Engine"]
        if has_behavioral_ml:
            signals.append("Isolation Forest ML")
        if multi_ip:
            signals.append("Cross-IP Correlation")

        incidents.append({
            "incident_id": "",
            "title": title,
            "severity": severity,
            "risk_score": incident_score,
            "risk_raw_total": risk_raw_total,
            "risk_breakdown": risk_breakdown,
            "confidence": confidence,
            "confidence_reason": confidence_reason,
            "source_ips": cluster_ips,
            "has_doc_ips": any(is_documentation_ip(ip) for ip in cluster_ips),
            "primary_ip": cluster_ips[0] if cluster_ips else "unknown",
            "targeted_users": cluster_users,
            "event_count": len(timeline),
            "overall_event_count": len(all_ip_events),
            "first_seen": first_seen,
            "last_seen": last_seen,
            "detection_window_first_seen": first_seen,
            "detection_window_last_seen": last_seen,
            "duration": detection_duration,
            "detection_duration": detection_duration,
            "overall_first_seen": overall_first_seen,
            "overall_last_seen": overall_last_seen,
            "overall_duration": overall_duration,
            "detection_window_label": f"{detection_win}m rule window · {corr_mins}m correlation cap",
            "signals": signals,
            "mitre_techniques": list(mitre_seen.values()),
            "rule_evidence": rule_evidence,
            "ml_evidence": ml_evidence,
            "evidence": evidence,
            "attack_sequence": _build_attack_sequence(
                timeline, has_compromise, multi_ip, has_spray
            ),
            "timeline": timeline,
            "playbook": _build_playbook(
                has_compromise, multi_ip, has_spray, cluster_ips, cluster_users
            ),
            "alerts": cluster_alerts,
        })

    # Include any uncorroborated ML Anomaly Candidate
    for ip, m in ml_by_ip.items():
        if ip in covered_ml_ips or m["status"] not in ("Confirmed Anomaly", "ML Anomaly Candidate", "Anomaly"):
            continue
        ip_events = sorted(
            [ev for ev in events if isinstance(ev, dict) and str(ev.get("source_ip") or "").strip() == ip],
            key=_event_sort_key,
        )
        timeline = [
            {
                "timestamp": str(ev.get("timestamp") or "unknown"),
                "source_ip": ip,
                "username": str(ev.get("username") or "unknown").strip(),
                "event_type": str(ev.get("event_type") or "unknown").strip(),
                "data_origin": ev.get("data_origin", "unknown"),
                "is_doc_ip": is_documentation_ip(ip),
                "role": "ML Flagged Event",
            }
            for ev in ip_events
        ]
        parsed_times = [parse_timestamp(t["timestamp"]) for t in timeline]
        parsed_times = [p for p in parsed_times if p is not None]
        duration = _format_duration(
            min(parsed_times) if parsed_times else None,
            max(parsed_times) if parsed_times else None,
        )
        ml_ev_item = {
            "source_ip": ip,
            "status": m["status"],
            "decision_score": m["score"],
            "score_meaning": (
                "Negative Isolation Forest decision_function (< 0 indicates statistical outlier; "
                "not a risk score or attack probability)"
            ),
            "explanation": m["explanation"],
            "corroboration": m.get("corroboration", ""),
        }
        confidence, confidence_reason = _calculate_confidence([], [m])
        incidents.append({
            "incident_id": "",
            "title": f"ML Behavioral Outlier Candidate ({ip})",
            "severity": "MEDIUM",
            "risk_score": 45,
            "risk_raw_total": 45,
            "risk_breakdown": [{
                "label": "Isolation Forest Behavioral Outlier",
                "points": 45,
                "detail": f"Uncorroborated ML outlier with decision score {m['score']} (+45 pts)",
            }],
            "confidence": confidence,
            "confidence_reason": confidence_reason,
            "source_ips": [ip],
            "has_doc_ips": is_documentation_ip(ip),
            "primary_ip": ip,
            "targeted_users": sorted({t["username"] for t in timeline}),
            "event_count": len(timeline),
            "overall_event_count": len(timeline),
            "first_seen": timeline[0]["timestamp"] if timeline else "",
            "last_seen": timeline[-1]["timestamp"] if timeline else "",
            "detection_window_first_seen": timeline[0]["timestamp"] if timeline else "",
            "detection_window_last_seen": timeline[-1]["timestamp"] if timeline else "",
            "duration": duration,
            "detection_duration": duration,
            "overall_first_seen": timeline[0]["timestamp"] if timeline else "",
            "overall_last_seen": timeline[-1]["timestamp"] if timeline else "",
            "overall_duration": duration,
            "detection_window_label": f"{DEFAULT_WINDOW_MINUTES}m rule window · {corr_mins}m correlation cap",
            "signals": ["Isolation Forest ML"],
            "mitre_techniques": [],
            "rule_evidence": [],
            "ml_evidence": [ml_ev_item],
            "evidence": [f"[ML {m['status']} | {ip} | score={m['score']}] {m['explanation']}"],
            "attack_sequence": _build_attack_sequence(timeline, False, False, False),
            "timeline": timeline,
            "playbook": _build_playbook(False, False, False, [ip], sorted({t["username"] for t in timeline})),
            "alerts": [],
        })

    incidents.sort(key=lambda inc: (inc["risk_score"], inc["event_count"]), reverse=True)
    ip_to_incident = {}
    for idx, inc in enumerate(incidents, start=1):
        inc_id = f"INC-{idx:03d}"
        inc["incident_id"] = inc_id
        for a in inc.get("alerts", []):
            if a.get("id"):
                a["incident_id"] = inc_id
        for ip in inc.get("source_ips", []):
            ip_to_incident.setdefault(ip, inc_id)

    for m in ml_alerts:
        if m.get("source_ip") in ip_to_incident:
            m["incident_id"] = ip_to_incident[m["source_ip"]]

    return incidents
