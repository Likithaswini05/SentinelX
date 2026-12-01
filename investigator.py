"""Explainable Threat Investigation Engine: correlates rules, ML, and timelines into incidents."""

from collections import defaultdict
from datetime import datetime, timezone

from detector import classify_severity, parse_timestamp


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
                "stage": "1. Credential Guessing / Brute Force (Observed)",
                "detail": (
                    f"{len(failed_events)} failed login attempt(s) recorded between "
                    f"{first_fail['timestamp']} and {last_fail['timestamp']}."
                ),
            })

    if has_compromise and success_events:
        succ = success_events[0]
        stages.append({
            "stage": "2. Post-Failure Authentication Success (Observed)",
            "detail": (
                f"Account '{succ['username']}' authenticated successfully from {succ['source_ip']} "
                f"at {succ['timestamp']} after prior failures."
            ),
        })

    if multi_ip:
        distinct_ips = sorted({e["source_ip"] for e in failed_events})
        stages.append({
            "stage": "3. Multi-Source Targeting (Observed)",
            "detail": (
                f"Same target account(s) also received failed attempts from multiple IPs: "
                f"{', '.join(distinct_ips)}."
            ),
        })

    stages.append({
        "stage": "Next: Post-Auth Telemetry Check (Analyst Action)",
        "detail": (
            "Current log schema covers authentication events only; inspect session, sudo/API, "
            "and host audit logs to confirm whether post-authentication actions occurred."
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
            "phase": "Containment",
            "action": (
                f"Verify whether '{users_str}' login from {ips_str} was legitimate; "
                f"if unauthorized, immediately revoke active sessions and reset credentials."
            ),
        })
    steps.append({
        "phase": "Network Control",
        "action": f"Apply rate-limiting or temporary firewall/WAF block on {ips_str}.",
    })
    if spray or multi_ip:
        steps.append({
            "phase": "Identity Hardening",
            "action": (
                f"Audit '{users_str}' for MFA coverage, smart lockout policies, and "
                "restrict administrative access via VPN or IP allowlist."
            ),
        })
    steps.append({
        "phase": "Forensic Triage",
        "action": (
            f"Correlate authentication timestamps for {users_str} against VPN, SSH, "
            "cloud IAM, and application access logs."
        ),
    })
    return steps


def correlate_incidents(events, alerts, ml_alerts):
    """Correlate rule alerts, ML anomalies, and events into explainable incidents."""
    if not alerts and not ml_alerts:
        return []

    ml_by_ip = {item["source_ip"]: item for item in ml_alerts}

    # Build connected clusters across alerts sharing an IP or a targeted user
    n = len(alerts)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    ip_to_alert_idx = defaultdict(list)
    user_to_alert_idx = defaultdict(list)
    for idx, alert in enumerate(alerts):
        for ip in [p.strip() for p in str(alert["source_ip"]).split(",") if p.strip()]:
            ip_to_alert_idx[ip].append(idx)
        for user in alert.get("targeted_users", []):
            user_to_alert_idx[user].append(idx)

    for indices in ip_to_alert_idx.values():
        for i in range(1, len(indices)):
            union(indices[0], indices[i])

    for indices in user_to_alert_idx.values():
        if len(indices) > 1:
            for i in range(1, len(indices)):
                union(indices[0], indices[i])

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

        matched_ml = [ml_by_ip[ip] for ip in cluster_ips if ip in ml_by_ip]
        covered_ml_ips.update(cluster_ips)

        # Gather matching raw events chronologically
        ip_set = set(cluster_ips)
        user_set = set(cluster_users)
        related_events = [
            ev for ev in events
            if isinstance(ev, dict)
            and (
                str(ev.get("source_ip") or "").strip() in ip_set
                or (
                    str(ev.get("username") or "").strip() in user_set
                    and str(ev.get("event_type") or "").strip() == "failed_login"
                )
            )
        ]
        related_events.sort(key=_event_sort_key)

        has_compromise = any(a["rule_type"] == "compromise_after_failures" for a in cluster_alerts)
        has_spray = any(a["rule_type"] == "password_spray" for a in cluster_alerts)
        multi_ip = len(cluster_ips) >= 2

        max_rule_score = max(a["risk_score"] for a in cluster_alerts)
        ml_boost = 5 if any(m["status"] == "Anomaly" for m in matched_ml) else 0
        incident_score = min(100, max_rule_score + ml_boost)
        severity = classify_severity(incident_score)

        behavioral_ml_count = sum(1 for m in matched_ml if m["status"] == "Anomaly")
        if len(cluster_alerts) >= 2 or behavioral_ml_count >= 1:
            confidence = "High"
        elif max_rule_score >= 35:
            confidence = "Medium"
        else:
            confidence = "Low"

        # Build concise incident title
        users_label = ", ".join(cluster_users) if cluster_users else "unknown"
        if has_compromise and multi_ip:
            title = f"Multi-Source Brute Force & Potential Compromise ({users_label})"
        elif has_compromise:
            title = f"Post-Failure Credential Compromise Indicator ({users_label})"
        elif has_spray:
            title = f"Password Spraying Activity from {cluster_ips[0]}"
        elif multi_ip:
            title = f"Distributed Failed Logins Targeting {users_label}"
        else:
            title = cluster_alerts[0]["rule_name"]

        # Unique MITRE techniques (skip unmapped low-evidence alerts)
        mitre_seen = {}
        for alert in cluster_alerts:
            m = alert.get("mitre")
            if m and m.get("technique"):
                mitre_seen[m["technique"]] = m

        # Build factual evidence bullets
        evidence = []
        for alert in cluster_alerts:
            evidence.append(f"[Rule: {alert['rule_name']}] {alert['summary']}")
        for m in matched_ml:
            evidence.append(
                f"[ML {m['status']}: {m['source_ip']}] Score {m['score']} — {m['explanation']}"
            )

        # Build annotated timeline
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
                    "Post-Failure Success"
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
                "role": role,
            })

        first_seen = timeline[0]["timestamp"] if timeline else ""
        last_seen = timeline[-1]["timestamp"] if timeline else ""
        duration = _format_duration(
            min(parsed_times) if parsed_times else None,
            max(parsed_times) if parsed_times else None,
        )

        signals = ["Rule Detection Engine"]
        if any(m["status"] == "Anomaly" for m in matched_ml):
            signals.append("Isolation Forest ML")
        if multi_ip:
            signals.append("Cross-IP Correlation")

        incidents.append({
            "incident_id": "",  # assigned after sorting
            "title": title,
            "severity": severity,
            "risk_score": incident_score,
            "confidence": confidence,
            "source_ips": cluster_ips,
            "primary_ip": cluster_ips[0] if cluster_ips else "unknown",
            "targeted_users": cluster_users,
            "event_count": len(timeline),
            "first_seen": first_seen,
            "last_seen": last_seen,
            "duration": duration,
            "signals": signals,
            "mitre_techniques": list(mitre_seen.values()),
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

    # Include any behavioral ML anomaly not already covered by a rule alert
    for ip, m in ml_by_ip.items():
        if ip in covered_ml_ips or m["status"] != "Anomaly":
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
                "role": "ML Flagged Event",
            }
            for ev in ip_events
        ]
        incidents.append({
            "incident_id": "",
            "title": f"ML Behavioral Outlier Detected ({ip})",
            "severity": "MEDIUM",
            "risk_score": 45,
            "confidence": "Medium",
            "source_ips": [ip],
            "primary_ip": ip,
            "targeted_users": sorted({t["username"] for t in timeline}),
            "event_count": len(timeline),
            "first_seen": timeline[0]["timestamp"] if timeline else "",
            "last_seen": timeline[-1]["timestamp"] if timeline else "",
            "duration": "Observed span",
            "signals": ["Isolation Forest ML"],
            "mitre_techniques": [],
            "evidence": [f"[ML Anomaly: {ip}] Score {m['score']} — {m['explanation']}"],
            "attack_sequence": _build_attack_sequence(timeline, False, False, False),
            "timeline": timeline,
            "playbook": _build_playbook(False, False, False, [ip], sorted({t["username"] for t in timeline})),
            "alerts": [],
        })

    incidents.sort(key=lambda inc: (inc["risk_score"], inc["event_count"]), reverse=True)
    for idx, inc in enumerate(incidents, start=1):
        inc["incident_id"] = f"INC-{idx:03d}"

    return incidents
