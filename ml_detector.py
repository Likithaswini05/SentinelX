"""Explainable Isolation Forest anomaly detection for authentication events."""

from collections import defaultdict
from statistics import median
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from detector import parse_timestamp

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


def detect_anomalies(events):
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
        "unique_users": median(profiles[ip]["unique_users"] for ip in ips),
    }

    results = []
    for idx, prediction in enumerate(predictions):
        if prediction != -1:
            continue

        ip = ips[idx]
        profile = profiles[ip]
        reasons = _explain_profile(profile, medians)

        # Clearly distinguish high-volume behavioral anomalies from sparse 1-event statistical outliers
        if profile["total"] == 1 and profile["failed"] <= 1 and profile["post_failure_success"] == 0:
            status = "Low-Volume Outlier"
        else:
            status = "Anomaly"

        results.append({
            "source_ip": ip,
            "events": profile["total"],
            "failed_logins": profile["failed"],
            "successful_logins": profile["successful"],
            "unique_users": profile["unique_users"],
            "failure_ratio": profile["failure_ratio"],
            "post_failure_success": bool(profile["post_failure_success"]),
            "score": round(float(scores[idx]), 3),
            "status": status,
            "reasons": reasons,
            "explanation": "; ".join(reasons),
        })

    results.sort(key=lambda r: (r["status"] == "Anomaly", -r["score"]), reverse=True)
    small_note = (
        f" Note: small sample baseline (<{SMALL_DATASET_IP_WARNING} IPs); treat single-event outliers cautiously."
        if len(ips) < SMALL_DATASET_IP_WARNING
        else ""
    )
    return results, (
        f"Isolation Forest analyzed {len(ips)} source IPs across 6 standardized behavioral features "
        f"({sum(1 for r in results if r['status'] == 'Anomaly')} behavioral anomalies, "
        f"{sum(1 for r in results if r['status'] == 'Low-Volume Outlier')} low-volume outliers).{small_note}"
    )
