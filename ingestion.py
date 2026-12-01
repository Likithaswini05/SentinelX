"""Structured security event validation, ingestion, provenance tagging, and CSV sanitization."""

from datetime import datetime, timezone
import ipaddress
import json
import re

from detector import parse_timestamp

ALLOWED_EVENT_TYPES = {
    "failed_login",
    "successful_login",
}

ALLOWED_ORIGINS = {
    "synthetic_sample",
    "simulated",
    "ingested_external",
}

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@\-]{1,64}$")
MAX_BATCH_SIZE = 500

DOC_IP_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),      # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),   # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),    # RFC 5737 TEST-NET-3
    ipaddress.ip_network("2001:db8::/32"),     # RFC 3849 Documentation IPv6
)


def is_documentation_ip(ip_str):
    """Return True if ip_str belongs to an RFC 5737 / RFC 3849 documentation-reserved range."""
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in DOC_IP_NETWORKS)


def sanitize_csv_cell(value):
    """Neutralize spreadsheet formula injection characters in CSV cells."""
    text = "" if value is None else str(value)
    stripped = text.lstrip()
    if text and (text[0] in ("=", "+", "-", "@", "\t", "\r") or (stripped and stripped[0] in ("=", "+", "-", "@"))):
        return "'" + text
    return text


def validate_and_normalize_event(raw, default_origin="ingested_external"):
    """Validate one structured log entry and return (normalized_event, error_message)."""
    if not isinstance(raw, dict):
        return None, "Each event must be a JSON object."

    source_ip_raw = raw.get("source_ip")
    if not isinstance(source_ip_raw, str) or not source_ip_raw.strip():
        return None, "Field 'source_ip' is required and must be a non-empty string."
    try:
        normalized_ip = str(ipaddress.ip_address(source_ip_raw.strip()))
    except ValueError:
        return None, f"Invalid IP address: '{source_ip_raw}'."

    event_type = raw.get("event_type")
    if not isinstance(event_type, str) or event_type.strip() not in ALLOWED_EVENT_TYPES:
        allowed = ", ".join(sorted(ALLOWED_EVENT_TYPES))
        return None, f"Invalid 'event_type'. Allowed values: {allowed}."
    event_type = event_type.strip()

    username_raw = raw.get("username")
    if not isinstance(username_raw, str) or not username_raw.strip():
        return None, "Field 'username' is required and must be a non-empty string."
    username = username_raw.strip()
    if not USERNAME_RE.match(username):
        return None, (
            "Field 'username' must be 1-64 characters using letters, numbers, "
            "or . _ @ - only."
        )

    ts_raw = raw.get("timestamp")
    if ts_raw is None or (isinstance(ts_raw, str) and not ts_raw.strip()):
        timestamp = datetime.now(timezone.utc).isoformat()
    else:
        parsed = parse_timestamp(ts_raw)
        if parsed is None:
            return None, "Field 'timestamp' must be a valid ISO-8601 datetime string."
        timestamp = parsed.isoformat()

    origin_raw = raw.get("data_origin")
    if default_origin == "ingested_external":
        allowed_for_caller = {"ingested_external", "simulated"}
    else:
        allowed_for_caller = ALLOWED_ORIGINS

    if isinstance(origin_raw, str) and origin_raw.strip() in allowed_for_caller:
        data_origin = origin_raw.strip()
    else:
        data_origin = default_origin

    normalized = {
        "timestamp": timestamp,
        "source_ip": normalized_ip,
        "event_type": event_type,
        "username": username,
        "data_origin": data_origin,
    }

    service = raw.get("service")
    if isinstance(service, str) and service.strip():
        normalized["service"] = service.strip()[:40]

    return normalized, None


def validate_event_payload(payload, default_origin="ingested_external"):
    """Validate a single event object, list of events, or {'events': [...]} wrapper."""
    if isinstance(payload, dict) and "events" in payload:
        items = payload["events"]
    elif isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = [payload]
    else:
        return [], "Payload must be a JSON object, a JSON array, or {'events': [...]}."

    if not isinstance(items, list) or len(items) == 0:
        return [], "At least one event object is required."

    if len(items) > MAX_BATCH_SIZE:
        return [], f"Batch exceeds maximum limit of {MAX_BATCH_SIZE} events per request."

    normalized_events = []
    for idx, item in enumerate(items):
        normalized, err = validate_and_normalize_event(item, default_origin=default_origin)
        if err:
            return [], f"Event #{idx + 1}: {err}"
        normalized_events.append(normalized)

    return normalized_events, None


def append_live_events(live_file, events):
    """Safely append validated events as JSON lines to the live log file."""
    live_file.parent.mkdir(parents=True, exist_ok=True)
    with open(live_file, "a", encoding="utf-8") as handle:
        for ev in events:
            handle.write(json.dumps(ev) + "\n")
