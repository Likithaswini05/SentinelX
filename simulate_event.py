"""Interactive CLI utility to append a validated simulated security event to live_events.jsonl."""

from datetime import datetime, timezone
from pathlib import Path

from ingestion import append_live_events, validate_and_normalize_event

DATA_DIR = Path(__file__).resolve().parent / "data"
LIVE_FILE = DATA_DIR / "live_events.jsonl"


def main():
    ip = input("Enter test source IP: ").strip()
    username = input("Enter test username: ").strip()
    event_type = input("Event type (failed_login/successful_login): ").strip()

    raw_event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": ip,
        "event_type": event_type,
        "username": username,
        "data_origin": "simulated",
    }

    normalized, error = validate_and_normalize_event(raw_event, default_origin="simulated")
    if error:
        print(f"Validation error: {error}")
        return

    append_live_events(LIVE_FILE, [normalized])
    print("Simulated test event validated and added to data/live_events.jsonl.")


if __name__ == "__main__":
    main()
