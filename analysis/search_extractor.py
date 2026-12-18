from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

# Known search engines mapped to their query parameter key
SEARCH_ENGINES: Dict[str, str] = {
    "google.": "q",
    "bing.com": "q",
    "duckduckgo.com": "q",
    "search.yahoo.com": "p",
    "yandex.": "text",
    "brave.com": "q",
    "ecosia.org": "q",
    "baidu.com": "wd",
}


def extract_search_queries(parsed_records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Scan normalized 'history' records and extract search terms with full
    provenance (browser, profile, UTC timestamp, source SHA-256).
    """
    findings: List[Dict[str, Any]] = []

    for rec in parsed_records:
        if rec.get("artefact_type") != "history":
            continue

        data = rec.get("record_data", {})
        url = data.get("url") or ""
        if not url:
            continue

        parsed = urlparse(url)
        host = parsed.netloc.lower()
        qs = parse_qs(parsed.query)

        for domain_hint, param in SEARCH_ENGINES.items():
            if domain_hint in host and param in qs:
                query_text = qs[param][0].strip()
                if query_text:
                    findings.append({
                        "browser": rec.get("browser"),
                        "profile_name": rec.get("profile_name"),
                        "engine": host,
                        "query": query_text,
                        "url": url,
                        "timestamp_utc": rec.get("record_timestamp_utc"),
                        "source_file": rec.get("source_file"),
                        "source_sha256": rec.get("source_sha256"),
                    })
                break

    findings.sort(key=lambda x: x.get("timestamp_utc") or "", reverse=True)
    return findings
