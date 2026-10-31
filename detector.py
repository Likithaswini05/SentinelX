
from collections import Counter


def analyze_events(events):
    failed_logins = Counter()

    for event in events:
        if event.get("event_type") == "failed_login":
            failed_logins[event.get("source_ip", "unknown")] += 1

    alerts = []

    for ip, count in failed_logins.items():
        if count >= 3:
            severity = "HIGH" if count >= 5 else "MEDIUM"

            alerts.append({
                "source_ip": ip,
                "failed_attempts": count,
                "severity": severity,
                "risk_score": min(100, count * 15),
                "recommendation": (
                    "Investigate source IP and review authentication logs"
                )
            })

    return alerts
