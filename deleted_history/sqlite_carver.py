import datetime
import os
import re

URL_REGEX = re.compile(rb"https?://[A-Za-z0-9\-\._~:/\?#\[\]@!\$&'\(\)\*\+,;=%]{4,500}")


def _utc_now_iso():
    """Return current UTC timestamp in ISO-8601 format (Python 2.7 / 3.x safe)."""
    return datetime.datetime.utcnow().isoformat() + "Z"


def carve_urls_from_file(
    file_path,
    case_id,
    browser_name,
    profile_name,
    source_sha256="",
    max_results=1000,
):
    """
    Carve residual HTTP/HTTPS URL strings from raw SQLite or WAL binary data.
    Useful for surfacing URLs that remain in freelist/unallocated space after deletion.
    """
    if not file_path or not os.path.exists(file_path) or not os.path.isfile(file_path):
        return []

    now_utc = _utc_now_iso()
    source_name = os.path.basename(file_path)
    seen = set()
    records = []

    try:
        f = open(file_path, "rb")
        try:
            raw_data = f.read()
        finally:
            f.close()
    except (OSError, IOError):
        return []

    for match in URL_REGEX.finditer(raw_data):
        try:
            url = match.group(0).decode("ascii", "ignore").rstrip(".,;:)\"]'")
        except Exception:
            continue

        if url in seen or len(url) < 10:
            continue
        seen.add(url)

        records.append({
            "case_id": case_id,
            "browser": browser_name,
            "profile_name": profile_name,
            "artefact_type": "carved_url",
            "source_file": source_name,
            "record_timestamp_utc": now_utc,
            "record_data": {
                "url": url,
                "byte_offset": match.start(),
                "note": "Carved from raw binary/WAL; requires corroboration (may include active or deleted rows).",
            },
            "source_sha256": source_sha256,
            "acquisition_status": "carved",
        })

        if len(records) >= max_results:
            break

    return records