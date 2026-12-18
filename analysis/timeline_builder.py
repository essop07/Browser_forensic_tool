import datetime
from typing import Any, Dict, List, Optional


def normalize_timestamps(timestamp_str: Optional[str]) -> Optional[str]:
    """Ensure any ISO-8601 timestamp string is normalized to UTC ISO format."""
    if not timestamp_str:
        return None
    try:
        dt = datetime.datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc).isoformat()
    except ValueError:
        return None


def _summarize_record(rec: Dict[str, Any]) -> str:
    a_type = rec.get("artefact_type", "")
    data = rec.get("record_data", {})
    if a_type == "history":
        return f"Visited: {data.get('title') or ''} ({data.get('url', '')})".strip()
    if a_type == "downloads":
        return f"Downloaded: {data.get('target_path') or data.get('annotation_content') or data.get('source_url', '')}"
    if a_type == "bookmarks":
        return f"Bookmarked: {data.get('title') or data.get('name') or ''} ({data.get('url', '')})".strip()
    if a_type == "cookies_metadata":
        host = data.get("host_key") or data.get("host") or ""
        return f"Cookie metadata: {host} [{data.get('name', '')}]"
    if a_type == "login_data_summary":
        return f"Login store summary: {data.get('saved_login_count', 0)} saved origins (no passwords extracted)"
    return f"{a_type} event"


def build_activity_timeline(
    parsed_records: List[Dict[str, Any]],
    descending: bool = True,
) -> List[Dict[str, Any]]:
    """Build a unified chronological timeline across all normalized browser records."""
    timeline: List[Dict[str, Any]] = []

    for rec in parsed_records:
        ts_utc = normalize_timestamps(rec.get("record_timestamp_utc"))
        if not ts_utc:
            continue
        timeline.append({
            "timestamp_utc": ts_utc,
            "browser": rec.get("browser"),
            "profile_name": rec.get("profile_name"),
            "artefact_type": rec.get("artefact_type"),
            "summary": _summarize_record(rec),
            "source_file": rec.get("source_file"),
            "source_sha256": rec.get("source_sha256"),
        })

    timeline.sort(key=lambda item: item["timestamp_utc"], reverse=descending)
    return timeline
