"""Rule-based security event detection, risk scoring, and MITRE ATT&CK mapping."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import os

PRIVILEGED_ACCOUNTS = {
    "admin",
    "administrator",
    "root",
    "sysadmin",
    "superuser",
    "ubuntu",
    "ec2-user",
    "postgres",
    "sa",
}

DEFAULT_WINDOW_MINUTES = int(os.environ.get("SENTINELX_BRUTE_FORCE_WINDOW_MINUTES", 15))
DEFAULT_FAILED_THRESHOLD = int(os.environ.get("SENTINELX_BRUTE_FORCE_THRESHOLD", 3))
DEFAULT_SPRAY_THRESHOLD = int(os.environ.get("SENTINELX_SPRAY_THRESHOLD", 3))

MITRE_TECHNIQUES = {
    "brute_force": {
        "technique": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
        "rationale": (
            "Repeated failed authentication attempts from a single source within a "
            "short time window indicate automated or manual password guessing."
        ),
    },
    "compromise_after_failures": {
        "technique": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence / Privilege Escalation / Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1078/",
        "rationale": (
            "Suggested mapping: a successful login following repeated failed attempts on the same "
            "source/account aligns with potential valid-account abuse, requiring owner verification "
            "before treating the technique as confirmed."
        ),
    },
    "password_spray": {
        "technique": "T1110.003",
        "name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/003/",
        "rationale": (
            "Failed logins distributed across multiple distinct usernames from one "
            "source IP within a short window align with horizontal password spraying."
        ),
    },
    "targeted_account": {
        "technique": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
        "rationale": (
            "Multiple distinct source IPs failing authentication against the same "
            "account within the observation window indicates distributed targeting."
        ),
    },
}


def parse_timestamp(value):
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime, or None."""
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def classify_severity(score):
    """Map a 0-100 risk score into LOW, MEDIUM, HIGH, or CRITICAL."""
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def get_mitre_mapping(alert):
    """Return the MITRE ATT&CK mapping dictionary for a supported alert rule, or None."""
    rule_type = alert.get("rule_type") if isinstance(alert, dict) else None
    mapping = MITRE_TECHNIQUES.get(rule_type)
    if mapping is None:
        return None
    result = dict(mapping)
    if isinstance(alert, dict) and alert.get("detection_reasons"):
        result["evidence"] = "; ".join(alert["detection_reasons"])
    return result


def _best_window_slice(entries, window_minutes):
    """Return the subset of chronological entries forming the densest time window."""
    timestamped = [e for e in entries if e["ts"] is not None]
    if not timestamped:
        return entries

    timestamped.sort(key=lambda e: e["ts"])
    window = timedelta(minutes=max(1, window_minutes))
    left = 0
    best_slice = timestamped[:1]

    for right in range(len(timestamped)):
        while timestamped[right]["ts"] - timestamped[left]["ts"] > window:
            left += 1
        candidate = timestamped[left : right + 1]
        if len(candidate) > len(best_slice):
            best_slice = candidate

    return best_slice


def _calculate_risk_score(
    failed_count,
    window_failed_count,
    window_minutes,
    has_post_failure_success,
    privileged_targeted,
    distinct_users,
    distinct_ips=1,
):
    """Calculate a deterministic 0-100 risk score with transparent factor breakdown."""
    factors = []

    volume_pts = min(35, failed_count * 7)
    if volume_pts > 0:
        factors.append({
            "label": "Failed Login Volume",
            "points": volume_pts,
            "detail": f"{failed_count} failed attempt(s) observed (+{volume_pts} pts)",
        })

    if window_failed_count >= 3:
        burst_pts = min(20, 10 + (window_failed_count - 3) * 3)
        factors.append({
            "label": "Time-Window Burst",
            "points": burst_pts,
            "detail": (
                f"{window_failed_count} failures within {window_minutes}-minute window "
                f"(+{burst_pts} pts)"
            ),
        })

    if has_post_failure_success:
        compromise_pts = 25
        factors.append({
            "label": "Post-Failure Success",
            "points": compromise_pts,
            "detail": "Successful login occurred after repeated failures (+25 pts)",
        })

    if privileged_targeted:
        priv_pts = 15
        factors.append({
            "label": "Privileged Account Targeted",
            "points": priv_pts,
            "detail": "Targeted account belongs to high-value/privileged role (+15 pts)",
        })

    if distinct_users >= 3:
        spray_pts = min(15, distinct_users * 4)
        factors.append({
            "label": "Multi-User Targeting",
            "points": spray_pts,
            "detail": f"{distinct_users} distinct usernames targeted (+{spray_pts} pts)",
        })

    if distinct_ips >= 2:
        dist_pts = min(15, distinct_ips * 6)
        factors.append({
            "label": "Distributed Source IPs",
            "points": dist_pts,
            "detail": f"{distinct_ips} distinct source IPs involved (+{dist_pts} pts)",
        })

    total_score = min(100, sum(f["points"] for f in factors))
    return total_score, factors


def _build_guidance(rule_type, source_ip, usernames):
    """Build clear explanation and actionable remediation steps for an alert."""
    users_text = ", ".join(sorted(usernames)) if usernames else "unknown"

    if rule_type == "compromise_after_failures":
        return {
            "summary": (
                f"Source {source_ip} logged repeated failures followed by a successful "
                f"login on account(s): {users_text} (potential compromise indicator — requires verification)."
            ),
            "why_suspicious": (
                "Repeated authentication failures immediately preceding a valid login can indicate "
                "password guessing succeeded; verify with the account owner before assuming compromise."
            ),
            "recommendation": (
                f"Verify session legitimacy for {users_text}, revoke active tokens, "
                f"enforce MFA, and block/rate-limit {source_ip}."
            ),
            "remediation_steps": [
                f"Confirm immediately with the owner of '{users_text}' whether the login from {source_ip} was authorized.",
                f"Revoke active sessions/tokens and rotate credentials for {users_text} if unverified.",
                f"Block or temporarily quarantine {source_ip} at the firewall/WAF and review downstream audit logs.",
                "Require MFA and account lockout thresholds on authentication endpoints.",
            ],
        }

    if rule_type == "password_spray":
        return {
            "summary": (
                f"Source {source_ip} attempted failed logins across {len(usernames)} "
                f"distinct accounts ({users_text})."
            ),
            "why_suspicious": (
                "Testing passwords across multiple usernames within a short window avoids "
                "per-account lockout thresholds and aligns with password spraying."
            ),
            "recommendation": (
                f"Rate-limit or block {source_ip}, audit targeted accounts for weak passwords, "
                "and check for any subsequent successful logins."
            ),
            "remediation_steps": [
                f"Block or apply strict rate-limiting to {source_ip}.",
                "Audit all targeted accounts for password reuse or weak/default credentials.",
                "Enable smart lockout and anomalous IP velocity rules across identity providers.",
            ],
        }

    if rule_type == "targeted_account":
        return {
            "summary": (
                f"Account '{users_text}' experienced failed login attempts from multiple "
                "distinct source IP addresses."
            ),
            "why_suspicious": (
                "Distributed failures against a single username within the observation window "
                "can indicate coordinated brute force or credential stuffing."
            ),
            "recommendation": (
                f"Harden '{users_text}' with MFA, restrict remote administrative login, "
                "and monitor all source IPs targeting this account."
            ),
            "remediation_steps": [
                f"Verify MFA enforcement and strong password policy for '{users_text}'.",
                "Restrict administrative logins by VPN, bastion host, or IP allowlist.",
                "Correlate all source IPs targeting this username for timing patterns.",
            ],
        }

    if rule_type == "suspicious_auth_pattern":
        return {
            "summary": (
                f"Low-volume failed authentication against privileged account ({users_text}) "
                f"from {source_ip}."
            ),
            "why_suspicious": (
                "Even isolated failures on administrative accounts warrant review to "
                "distinguish operator typos from early probing."
            ),
            "recommendation": (
                f"Monitor {source_ip} for additional failures and verify whether {users_text} "
                "attempts correspond to legitimate admin activity."
            ),
            "remediation_steps": [
                f"Confirm if an administrator legitimately accessed '{users_text}' from {source_ip}.",
                "Monitor for repeated failures or additional targeted usernames.",
            ],
        }

    return {
        "summary": (
            f"Source {source_ip} generated repeated failed login attempts targeting {users_text}."
        ),
        "why_suspicious": (
            "Multiple failed logins from one source within the configured time window "
            "indicate automated credential guessing or brute-force probing."
        ),
        "recommendation": (
            f"Apply rate-limiting or temporary block on {source_ip} and review auth logs "
            f"for {users_text}."
        ),
        "remediation_steps": [
            f"Block or throttle {source_ip} if the traffic is unrecognized.",
            f"Review authentication history for {users_text} to ensure no compromise occurred.",
            "Enforce MFA and progressive backoff on repeated authentication failures.",
        ],
    }


def analyze_events(
    events,
    window_minutes=None,
    failed_threshold=None,
    spray_threshold=None,
):
    """Analyze authentication events using configurable time windows and return alerts."""
    if not isinstance(events, list):
        return []

    win_mins = max(1, int(window_minutes if window_minutes is not None else DEFAULT_WINDOW_MINUTES))
    fail_thresh = max(2, int(failed_threshold if failed_threshold is not None else DEFAULT_FAILED_THRESHOLD))
    spray_thresh = max(2, int(spray_threshold if spray_threshold is not None else DEFAULT_SPRAY_THRESHOLD))

    ip_events = defaultdict(list)
    user_failed_events = defaultdict(list)

    for event in events:
        if not isinstance(event, dict):
            continue
        ip = str(event.get("source_ip") or "unknown").strip() or "unknown"
        username = str(event.get("username") or "unknown").strip() or "unknown"
        event_type = str(event.get("event_type") or "").strip()
        ts = parse_timestamp(event.get("timestamp"))

        entry = {
            "event": event,
            "ip": ip,
            "username": username,
            "event_type": event_type,
            "ts": ts,
        }
        ip_events[ip].append(entry)
        if event_type == "failed_login":
            user_failed_events[username].append(entry)

    alerts = []

    for ip, entries in ip_events.items():
        entries_sorted = sorted(
            entries,
            key=lambda e: (e["ts"] is None, e["ts"] or datetime.min.replace(tzinfo=timezone.utc)),
        )
        failed_entries = [e for e in entries_sorted if e["event_type"] == "failed_login"]
        success_entries = [e for e in entries_sorted if e["event_type"] == "successful_login"]

        if not failed_entries:
            continue

        window_failed = _best_window_slice(failed_entries, win_mins)
        window_failed_count = len(window_failed)
        window_users = {e["username"] for e in window_failed}
        all_failed_users = {e["username"] for e in failed_entries}

        # Evaluate whether a successful login happened within a post-failure window
        post_failure_success_event = None
        post_failure_window_failures = []
        if success_entries and len(failed_entries) >= 2:
            window_delta = timedelta(minutes=win_mins)
            for succ in success_entries:
                if succ["ts"] is None:
                    post_failure_success_event = succ
                    post_failure_window_failures = list(failed_entries)
                    break
                prior_recent_failures = [
                    f for f in failed_entries
                    if f["ts"] is not None and timedelta(0) <= (succ["ts"] - f["ts"]) <= window_delta
                ]
                if len(prior_recent_failures) >= 2:
                    post_failure_success_event = succ
                    post_failure_window_failures = prior_recent_failures
                    break

        has_post_failure_success = post_failure_success_event is not None
        privileged_targeted = any(u.lower() in PRIVILEGED_ACCOUNTS for u in all_failed_users)

        rule_type = None
        rule_name = None
        detection_reasons = []
        triggered_entries = []

        if has_post_failure_success:
            rule_type = "compromise_after_failures"
            rule_name = "Post-Failure Successful Login Indicator"
            triggered_entries = post_failure_window_failures + [post_failure_success_event]
            detection_reasons.append(
                f"{len(post_failure_window_failures)} failed login(s) within {win_mins}m window: "
                f"{post_failure_window_failures[0]['event'].get('timestamp', 'unknown')} to "
                f"{post_failure_window_failures[-1]['event'].get('timestamp', 'unknown')}"
            )
            detection_reasons.append(
                f"Followed by successful_login for '{post_failure_success_event['username']}' "
                f"at {post_failure_success_event['event'].get('timestamp', 'unknown')}"
            )
        elif len(window_users) >= spray_thresh:
            rule_type = "password_spray"
            rule_name = "Password Spraying Detected"
            triggered_entries = window_failed
            detection_reasons.append(
                f"{window_failed_count} failed attempts across {len(window_users)} distinct accounts "
                f"within {win_mins}m window ({window_failed[0]['event'].get('timestamp', 'unknown')} "
                f"to {window_failed[-1]['event'].get('timestamp', 'unknown')})"
            )
        elif window_failed_count >= fail_thresh:
            rule_type = "brute_force"
            rule_name = "Repeated Failed Logins (Brute Force)"
            triggered_entries = window_failed
            detection_reasons.append(
                f"{window_failed_count} failed logins within {win_mins}m window "
                f"(threshold: {fail_thresh}) from {window_failed[0]['event'].get('timestamp', 'unknown')} "
                f"to {window_failed[-1]['event'].get('timestamp', 'unknown')}"
            )
        elif privileged_targeted:
            rule_type = "suspicious_auth_pattern"
            rule_name = "Privileged Account Login Failure"
            triggered_entries = [
                e for e in window_failed if e["username"].lower() in PRIVILEGED_ACCOUNTS
            ] or window_failed[:1]
            detection_reasons.append(
                f"{len(triggered_entries)} isolated failed login(s) against privileged account "
                f"({', '.join(sorted({e['username'] for e in triggered_entries}))}) at "
                f"{triggered_entries[0]['event'].get('timestamp', 'unknown')}; below brute-force threshold"
            )

        if not rule_type:
            continue

        triggered_sorted = sorted(
            triggered_entries,
            key=lambda e: (e["ts"] is None, e["ts"] or datetime.min.replace(tzinfo=timezone.utc)),
        )
        triggered_failed = [e for e in triggered_sorted if e["event_type"] == "failed_login"]
        effective_users = {e["username"] for e in triggered_failed} or all_failed_users
        effective_privileged = any(u.lower() in PRIVILEGED_ACCOUNTS for u in effective_users)
        effective_failed_count = len(triggered_failed) or len(failed_entries)
        effective_window_failed_count = (
            len(post_failure_window_failures)
            if rule_type == "compromise_after_failures"
            else window_failed_count
        )

        risk_score, risk_factors = _calculate_risk_score(
            failed_count=effective_failed_count,
            window_failed_count=effective_window_failed_count,
            window_minutes=win_mins,
            has_post_failure_success=has_post_failure_success,
            privileged_targeted=effective_privileged,
            distinct_users=len(effective_users),
            distinct_ips=1,
        )
        severity = classify_severity(risk_score)
        guidance = _build_guidance(rule_type, ip, effective_users)

        det_first_seen = triggered_sorted[0]["event"].get("timestamp", "")
        det_last_seen = triggered_sorted[-1]["event"].get("timestamp", "")
        overall_first_seen = entries_sorted[0]["event"].get("timestamp", "")
        overall_last_seen = entries_sorted[-1]["event"].get("timestamp", "")

        alert = {
            "id": f"ALT-{ip.replace(':', '_')}",
            "rule_type": rule_type,
            "rule_name": rule_name,
            "source_ip": ip,
            "failed_attempts": effective_failed_count,
            "overall_failed_attempts": len(failed_entries),
            "window_failed_attempts": effective_window_failed_count,
            "window_minutes": win_mins,
            "successful_attempts": len(success_entries),
            "total_events": len(entries_sorted),
            "targeted_users": sorted(effective_users),
            "burst_10m": effective_window_failed_count,
            "post_failure_success": has_post_failure_success,
            "severity": severity,
            "risk_score": risk_score,
            "risk_factors": risk_factors,
            "detection_reasons": detection_reasons,
            "triggered_timestamps": [
                e["event"].get("timestamp", "") for e in triggered_sorted
            ],
            "summary": guidance["summary"],
            "why_suspicious": guidance["why_suspicious"],
            "recommendation": guidance["recommendation"],
            "remediation_steps": guidance["remediation_steps"],
            "detection_window_first_seen": det_first_seen,
            "detection_window_last_seen": det_last_seen,
            "overall_first_seen": overall_first_seen,
            "overall_last_seen": overall_last_seen,
            "first_seen": det_first_seen,
            "last_seen": det_last_seen,
        }
        alert["mitre"] = get_mitre_mapping(alert)
        alerts.append(alert)

    # Distributed / multi-IP targeting against the same username WITHIN the correlation window
    for username, entries in user_failed_events.items():
        entries_sorted = sorted(
            entries,
            key=lambda e: (e["ts"] is None, e["ts"] or datetime.min.replace(tzinfo=timezone.utc)),
        )
        window_slice = _best_window_slice(entries_sorted, win_mins)
        window_ips = sorted({e["ip"] for e in window_slice})
        if len(window_ips) >= 2:
            privileged_targeted = username.lower() in PRIVILEGED_ACCOUNTS
            risk_score, risk_factors = _calculate_risk_score(
                failed_count=len(window_slice),
                window_failed_count=len(window_slice),
                window_minutes=win_mins,
                has_post_failure_success=False,
                privileged_targeted=privileged_targeted,
                distinct_users=1,
                distinct_ips=len(window_ips),
            )
            severity = classify_severity(risk_score)
            guidance = _build_guidance("targeted_account", ", ".join(window_ips), {username})
            reasons = [
                f"Account '{username}' received {len(window_slice)} failed logins from "
                f"{len(window_ips)} distinct IPs ({', '.join(window_ips)}) within {win_mins}m window "
                f"({window_slice[0]['event'].get('timestamp', 'unknown')} to "
                f"{window_slice[-1]['event'].get('timestamp', 'unknown')})"
            ]

            det_first = window_slice[0]["event"].get("timestamp", "")
            det_last = window_slice[-1]["event"].get("timestamp", "")
            overall_first = entries_sorted[0]["event"].get("timestamp", "")
            overall_last = entries_sorted[-1]["event"].get("timestamp", "")

            alert = {
                "id": f"ALT-USER-{username}",
                "rule_type": "targeted_account",
                "rule_name": "Distributed Account Targeting",
                "source_ip": ", ".join(window_ips),
                "failed_attempts": len(window_slice),
                "overall_failed_attempts": len(entries_sorted),
                "window_failed_attempts": len(window_slice),
                "window_minutes": win_mins,
                "successful_attempts": 0,
                "total_events": len(window_slice),
                "targeted_users": [username],
                "burst_10m": len(window_slice),
                "post_failure_success": False,
                "severity": severity,
                "risk_score": risk_score,
                "risk_factors": risk_factors,
                "detection_reasons": reasons,
                "triggered_timestamps": [
                    e["event"].get("timestamp", "") for e in window_slice
                ],
                "summary": guidance["summary"],
                "why_suspicious": guidance["why_suspicious"],
                "recommendation": guidance["recommendation"],
                "remediation_steps": guidance["remediation_steps"],
                "detection_window_first_seen": det_first,
                "detection_window_last_seen": det_last,
                "overall_first_seen": overall_first,
                "overall_last_seen": overall_last,
                "first_seen": det_first,
                "last_seen": det_last,
            }
            alert["mitre"] = get_mitre_mapping(alert)
            alerts.append(alert)

    alerts.sort(key=lambda a: (a["risk_score"], a["failed_attempts"]), reverse=True)
    return alerts
