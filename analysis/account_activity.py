from collections import Counter
from typing import Any, Dict, List
from urllib.parse import urlparse

GMAIL_HOSTS = ("mail.google.com", "accounts.google.com")
GMAIL_KEYWORDS = ("gmail", "mail.google.com", "inbox")


def identify_gmail_related_urls(parsed_records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Identify Gmail-related web activity from non-secret browser history,
    bookmarks, and cookie metadata. Never extracts tokens or passwords.
    """
    matches: List[Dict[str, Any]] = []

    for rec in parsed_records:
        a_type = rec.get("artefact_type")
        data = rec.get("record_data", {})

        if a_type in ("history", "bookmarks"):
            url = (data.get("url") or "").lower()
            title = (data.get("title") or data.get("name") or "").lower()
            if any(h in url for h in GMAIL_HOSTS) or any(k in title for k in GMAIL_KEYWORDS):
                matches.append({
                    "artefact_type": a_type,
                    "browser": rec.get("browser"),
                    "profile_name": rec.get("profile_name"),
                    "url": data.get("url"),
                    "title": data.get("title") or data.get("name"),
                    "timestamp_utc": rec.get("record_timestamp_utc"),
                    "source_file": rec.get("source_file"),
                    "source_sha256": rec.get("source_sha256"),
                })
        elif a_type == "cookies_metadata":
            host = (data.get("host_key") or data.get("host") or "").lower()
            if "mail.google.com" in host or "accounts.google.com" in host:
                matches.append({
                    "artefact_type": "cookies_metadata",
                    "browser": rec.get("browser"),
                    "profile_name": rec.get("profile_name"),
                    "host": host,
                    "cookie_name": data.get("name"),
                    "timestamp_utc": rec.get("record_timestamp_utc"),
                    "source_file": rec.get("source_file"),
                    "source_sha256": rec.get("source_sha256"),
                })

    matches.sort(key=lambda x: x.get("timestamp_utc") or "", reverse=True)
    return matches


def summarize_site_activity(parsed_records: List[Dict[str, Any]], top_n: int = 20) -> Dict[str, Any]:
    """
    Summarize top visited domains and visit counts across all parsed history records.
    """
    domain_counts: Counter = Counter()
    total_visits = 0

    for rec in parsed_records:
        if rec.get("artefact_type") != "history":
            continue
        data = rec.get("record_data", {})
        url = data.get("url") or ""
        if not url:
            continue
        netloc = urlparse(url).netloc.lower()
        if not netloc:
            continue
        visits = int(data.get("visit_count") or 1)
        domain_counts[netloc] += visits
        total_visits += visits

    return {
        "total_history_records": sum(1 for r in parsed_records if r.get("artefact_type") == "history"),
        "total_weighted_visits": total_visits,
        "unique_domains": len(domain_counts),
        "top_domains": [
            {"domain": domain, "visits": count}
            for domain, count in domain_counts.most_common(top_n)
        ],
    }
