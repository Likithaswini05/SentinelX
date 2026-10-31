
import json
from pathlib import Path
from datetime import datetime, timezone

data_dir = Path(__file__).resolve().parent / "data"
data_dir.mkdir(exist_ok=True)

live_file = data_dir / "live_events.jsonl"

ip = input("Enter test source IP: ").strip()
username = input("Enter test username: ").strip()
event_type = input(
    "Event type (failed_login/successful_login): "
).strip()

if event_type not in ("failed_login", "successful_login"):
    print("Invalid event type.")
else:
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": ip,
        "event_type": event_type,
        "username": username
    }

    with open(live_file, "a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")

    print("Test event added to live log.")
