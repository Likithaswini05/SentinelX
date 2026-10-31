from collections import defaultdict
from sklearn.ensemble import IsolationForest


def detect_anomalies(events):
    sources = defaultdict(lambda: {
        "total": 0,
        "failed": 0,
        "successful": 0,
        "users": set()
    })

    for event in events:
        ip = event.get("source_ip", "unknown")
        item = sources[ip]
        item["total"] += 1
        item["users"].add(event.get("username", "unknown"))

        if event.get("event_type") == "failed_login":
            item["failed"] += 1
        elif event.get("event_type") == "successful_login":
            item["successful"] += 1

    if len(sources) < 5:
        return [], "Add events from at least 5 different IP addresses for ML analysis."

    ips = list(sources.keys())
    features = []

    for ip in ips:
        item = sources[ip]
        features.append([
            item["total"],
            item["failed"],
            item["successful"],
            len(item["users"])
        ])

    model = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=42
    )
    predictions = model.fit_predict(features)
    scores = model.decision_function(features)

    results = []

    for i, prediction in enumerate(predictions):
        if prediction == -1:
            results.append({
                "source_ip": ips[i],
                "events": sources[ips[i]]["total"],
                "failed_logins": sources[ips[i]]["failed"],
                "score": round(float(scores[i]), 3),
                "status": "Anomaly"
            })

    return results, "Isolation Forest analysis completed."