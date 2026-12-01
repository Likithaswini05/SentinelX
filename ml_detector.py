"""Explainable Isolation Forest anomaly detection for authentication events."""

from collections import defaultdict
from statistics import median
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from detector import parse_timestamp
from ingestion import is_documentation_ip

MIN_UNIQUE_IPS = 5
MIN_TOTAL_EVENTS = 6
SMALL_DATASET_IP_WARNING = 20


def _build_ip_profiles(events):
    """Aggregate behavioral features per source IP from normalized events."""
    sources = defaultdict(lambda: {
        "total": 0,
        "failed": 0,
        "successful": 0,
        "users": set(),
        "timestamps": [],
        "ordered": [],
    })

    for event in events:
        if not isinstance(event, dict):
            continue
        ip = str(event.get("source_ip") or "unknown").strip() or "unknown"
        item = sources[ip]
        item["total"] += 1
        item["users"].add(str(event.get("username") or "unknown").strip() or "unknown")
        ts = parse_timestamp(event.get("timestamp"))
        if ts is not None:
            item["timestamps"].append(ts)
        event_type = str(event.get("event_type") or "").strip()
        if event_type == "failed_login":
            item["failed"] += 1
        elif event_type == "successful_login":
            item["successful"] += 1
        item["ordered"].append((ts, event_type))

    profiles = {}
    for ip, item in sources.items():
        total = item["total"]
        failed = item["failed"]
        successful = item["successful"]
        unique_users = len(item["users"])
        failure_ratio = failed / total if total else 0.0

        # Check chronological post-failure success
        ordered = sorted(
            item["ordered"],
            key=lambda x: (x[0] is None, x[0].timestamp() if x[0] else 0.0),
        )
        saw_failure = False
        post_failure_success = 0
        for _, etype in ordered:
            if etype == "failed_login":
                saw_failure = True
            elif etype == "successful_login" and saw_failure:
                post_failure_success = 1
                break

        if len(item["timestamps"]) >= 2:
            span_seconds = (max(item["timestamps"]) - min(item["timestamps"])).total_seconds()
            span_minutes = max(1.0, span_seconds / 60.0)
            events_per_minute = total / span_minutes
        else:
            events_per_minute = float(total)

        profiles[ip] = {
            "total": total,
            "failed": failed,
            "successful": successful,
            "unique_users": unique_users,
            "failure_ratio": round(failure_ratio, 3),
            "post_failure_success": post_failure_success,
            "events_per_minute": round(events_per_minute, 3),
            "users": sorted(item["users"]),
        }

    return profiles


def _explain_profile(profile, medians):
    """Generate factual, human-readable reasons explaining why an IP stands out."""
    reasons = []

    if profile["failed"] > medians["failed"] and profile["failed"] >= 2:
        reasons.append(
            f"Elevated failed logins ({profile['failed']} vs dataset median {medians['failed']:g})"
        )
    elif profile["failed"] == 1 and profile["total"] == 1 and medians["failed"] == 0:
        reasons.append(
            "Single failed login stands out statistically because the baseline median is 0 failures"
        )

    if profile["total"] > medians["total"] and profile["total"] >= 3:
        reasons.append(
            f"Higher event volume ({profile['total']} events vs median {medians['total']:g})"
        )

    if profile["post_failure_success"] == 1:
        reasons.append("Observed successful login after prior authentication failure(s)")

    if profile["unique_users"] > medians["unique_users"] and profile["unique_users"] >= 2:
        reasons.append(
            f"Targeted {profile['unique_users']} distinct accounts (median {medians['unique_users']:g})"
        )

    if profile["failure_ratio"] >= 0.7 and profile["total"] >= 2:
        reasons.append(f"High failure ratio ({int(profile['failure_ratio'] * 100)}%)")

    if not reasons:
        reasons.append("Multivariate feature combination deviates from the dataset majority cluster")

    return reasons


def detect_anomalies(events, rule_alerts=None):
    """Run scaled Isolation Forest anomaly detection and return explainable results."""
    if not isinstance(events, list) or not events:
        return [], "No security events available for ML analysis."

    valid_events = [
        ev for ev in events
        if isinstance(ev, dict) and str(ev.get("source_ip") or "").strip()
    ]
    if len(valid_events) < MIN_TOTAL_EVENTS:
        return (
            [],
            f"Insufficient event volume ({len(valid_events)}/{MIN_TOTAL_EVENTS} valid events). "
            f"Add more events before running Isolation Forest analysis.",
        )

    profiles = _build_ip_profiles(valid_events)
    if len(profiles) < MIN_UNIQUE_IPS:
        return (
            [],
            f"Insufficient baseline diversity ({len(profiles)}/{MIN_UNIQUE_IPS} unique source IPs). "
            f"Add events from at least {MIN_UNIQUE_IPS} distinct IPs for Isolation Forest analysis.",
        )

    ips = sorted(profiles.keys())
    matrix = np.array(
        [
            [
                profiles[ip]["total"],
                profiles[ip]["failed"],
                profiles[ip]["failure_ratio"],
                profiles[ip]["unique_users"],
                profiles[ip]["post_failure_success"],
                profiles[ip]["events_per_minute"],
            ]
            for ip in ips
        ],
        dtype=float,
    )

    if not np.isfinite(matrix).all():
        return [], "Invalid numeric feature values encountered; ML analysis aborted safely."

    if np.all(np.std(matrix, axis=0) == 0):
        return [], "All source IPs exhibit identical behavior; no statistical anomalies detected."

    scaler = StandardScaler()
    scaled_matrix = scaler.fit_transform(matrix)

    model = IsolationForest(
        n_estimators=150,
        contamination="auto",
        random_state=42,
    )
    predictions = model.fit_predict(scaled_matrix)
    scores = model.decision_function(scaled_matrix)

    medians = {
        "total": median(profiles[ip]["total"] for ip in ips),
        "failed": median(profiles[ip]["failed"] for ip in ips),
        "failure_ratio": median(profiles[ip]["failure_ratio"] for ip in ips),
        "unique_users": median(profiles[ip]["unique_users"] for ip in ips),
        "post_failure_success": median(profiles[ip]["post_failure_success"] for ip in ips),
        "events_per_minute": median(profiles[ip]["events_per_minute"] for ip in ips),
    }
    means = np.mean(matrix, axis=0)
    stds = np.std(matrix, axis=0)
    feature_defs = [
        ("total", "Total Events", lambda v: f"{int(v)}"),
        ("failed", "Failed Logins", lambda v: f"{int(v)}"),
        ("failure_ratio", "Failure Ratio", lambda v: f"{int(round(v * 100))}%"),
        ("unique_users", "Unique Users", lambda v: f"{int(v)}"),
        ("post_failure_success", "Post-Fail Success", lambda v: "Yes" if v >= 1 else "No"),
        ("events_per_minute", "Burst Rate", lambda v: f"{v:.2f}/min"),
    ]

    # Index rule-based alerts by IP to distinguish Confirmed Anomalies vs ML Candidates
    alerts_by_ip = defaultdict(list)
    if isinstance(rule_alerts, list):
        for alert in rule_alerts:
            if not isinstance(alert, dict):
                continue
            for part in str(alert.get("source_ip") or "").split(","):
                ip_part = part.strip()
                if ip_part:
                    alerts_by_ip[ip_part].append(alert)

    results = []
    for idx, prediction in enumerate(predictions):
        if prediction != -1:
            continue

        ip = ips[idx]
        profile = profiles[ip]
        reasons = _explain_profile(profile, medians)

        feature_contributions = []
        for col_idx, (key, label, fmt) in enumerate(feature_defs):
            val = float(matrix[idx, col_idx])
            z = float((val - means[col_idx]) / stds[col_idx]) if stds[col_idx] > 0 else 0.0
            feature_contributions.append({
                "key": key,
                "label": label,
                "value": fmt(val),
                "baseline_median": fmt(medians[key]),
                "z_score": round(z, 2),
                "elevated": z >= 0.75,
            })

        matched_rules = alerts_by_ip.get(ip, [])
        strong_rules = [
            r for r in matched_rules
            if r.get("rule_type") in {
                "compromise_after_failures",
                "brute_force",
                "password_spray",
                "targeted_account",
            }
        ]

        if profile["total"] == 1 and profile["failed"] <= 1 and profile["post_failure_success"] == 0:
            status = "Low-Volume Outlier"
            corroboration = "Single-event sparse baseline outlier (no rule-level brute-force pattern)"
        elif strong_rules:
            status = "Confirmed Anomaly"
            rule_labels = ", ".join(sorted({r.get("rule_name", "") for r in strong_rules if r.get("rule_name")}))
            corroboration = f"Corroborated by rule detection: {rule_labels}"
        else:
            status = "ML Anomaly Candidate"
            corroboration = "Statistical anomaly only (no threshold rule triggered; analyst review needed)"

        results.append({
            "source_ip": ip,
            "is_doc_ip": is_documentation_ip(ip),
            "events": profile["total"],
            "failed_logins": profile["failed"],
            "successful_logins": profile["successful"],
            "unique_users": profile["unique_users"],
            "failure_ratio": profile["failure_ratio"],
            "post_failure_success": bool(profile["post_failure_success"]),
            "events_per_minute": profile["events_per_minute"],
            "feature_contributions": feature_contributions,
            "score": round(float(scores[idx]), 3),
            "status": status,
            "corroboration": corroboration,
            "reasons": reasons,
            "explanation": "; ".join(reasons),
        })

    priority = {"Confirmed Anomaly": 3, "ML Anomaly Candidate": 2, "Low-Volume Outlier": 1}
    results.sort(key=lambda r: (priority.get(r["status"], 0), -r["score"]), reverse=True)

    confirmed_cnt = sum(1 for r in results if r["status"] == "Confirmed Anomaly")
    candidate_cnt = sum(1 for r in results if r["status"] == "ML Anomaly Candidate")
    low_cnt = sum(1 for r in results if r["status"] == "Low-Volume Outlier")
    small_note = (
        f" Note: small sample baseline (<{SMALL_DATASET_IP_WARNING} IPs); treat single-event outliers cautiously."
        if len(ips) < SMALL_DATASET_IP_WARNING
        else ""
    )
    return results, (
        f"Isolation Forest analyzed {len(ips)} source IPs across 6 standardized features: "
        f"{confirmed_cnt} confirmed anomalies, {candidate_cnt} ML candidates, "
        f"{low_cnt} low-volume outliers. Decision scores < 0 indicate statistical isolation "
        f"(not attack probability or risk score).{small_note}"
    )
