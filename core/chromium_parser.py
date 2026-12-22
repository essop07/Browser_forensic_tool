import datetime
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

WEBKIT_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)

SESSION_COOKIE_HINTS = (
    "session", "sess", "sid", "jsessionid", "phpsessid",
    "aspsessionid", "auth", "token", "csrf", "xsrf", "jwt",
)


def _webkit_to_utc(microseconds: Optional[int]) -> Optional[str]:
    if not microseconds:
        return None
    try:
        return (WEBKIT_EPOCH + datetime.timedelta(microseconds=int(microseconds))).isoformat()
    except (OverflowError, ValueError):
        return None


def _is_likely_session_id(cookie_name: str) -> bool:
    low = (cookie_name or "").lower()
    return any(hint in low for hint in SESSION_COOKIE_HINTS)


def _envelope(
    case_id: str,
    browser: str,
    browser_version: str,
    profile_name: str,
    profile_path: str,
    artefact_type: str,
    source_file: str,
    timestamp_utc: Optional[str],
    record_data: Dict[str, Any],
    source_sha256: str,
) -> Dict[str, Any]:
    return {
        "case_id": case_id,
        "browser": browser,
        "browser_version": browser_version,
        "profile_name": profile_name,
        "profile_path": profile_path,
        "artefact_type": artefact_type,
        "source_file": source_file,
        "record_timestamp_utc": timestamp_utc,
        "record_data": record_data,
        "source_sha256": source_sha256,
        "acquisition_status": "acquired",
    }


def parse_chromium_history(
    acquired_db_path: str,
    case_id: str,
    browser: str,
    browser_version: str,
    profile_name: str,
    profile_path: str,
    source_sha256: str,
    limit: int = 500,
) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    conn = sqlite3.connect(f"file:{acquired_db_path}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        # Try redirect-aware query using visits.from_visit chain
        try:
            cur.execute(
                """
                SELECT
                    u.url,
                    u.title,
                    u.visit_count,
                    v.visit_time,
                    u_from.url AS from_url,
                    v.transition
                FROM visits v
                JOIN urls u ON v.url = u.id
                LEFT JOIN visits v_from ON v.from_visit = v_from.id
                LEFT JOIN urls u_from ON v_from.url = u_from.id
                ORDER BY v.visit_time DESC
                LIMIT ?
                """,
                (limit,),
            )
            for url, title, visit_count, visit_time, from_url, transition in cur.fetchall():
                ts_utc = _webkit_to_utc(visit_time)
                is_redirect = bool(from_url and from_url != url)
                records.append(
                    _envelope(
                        case_id, browser, browser_version, profile_name, profile_path,
                        "history", "History", ts_utc,
                        {
                            "url": url,
                            "title": title,
                            "visit_count": visit_count,
                            "original_last_visit_time": visit_time,
                            "original_url": from_url if is_redirect else url,
                            "redirect_url": url if is_redirect else "",
                            "is_redirect": is_redirect,
                            "transition": transition,
                        },
                        source_sha256,
                    )
                )
        except sqlite3.Error:
            # Fallback if visits table is unavailable
            cur.execute(
                """
                SELECT url, title, visit_count, last_visit_time
                FROM urls
                ORDER BY last_visit_time DESC
                LIMIT ?
                """,
                (limit,),
            )
            for url, title, visit_count, last_visit_time in cur.fetchall():
                ts_utc = _webkit_to_utc(last_visit_time)
                records.append(
                    _envelope(
                        case_id, browser, browser_version, profile_name, profile_path,
                        "history", "History", ts_utc,
                        {
                            "url": url,
                            "title": title,
                            "visit_count": visit_count,
                            "original_last_visit_time": last_visit_time,
                            "original_url": url,
                            "redirect_url": "",
                            "is_redirect": False,
                        },
                        source_sha256,
                    )
                )
    finally:
        conn.close()
    return records


def parse_chromium_downloads(
    acquired_db_path: str,
    case_id: str,
    browser: str,
    browser_version: str,
    profile_name: str,
    profile_path: str,
    source_sha256: str,
    limit: int = 500,
) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    conn = sqlite3.connect(f"file:{acquired_db_path}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT target_path, tab_url, start_time, end_time, state, total_bytes
            FROM downloads
            ORDER BY start_time DESC
            LIMIT ?
            """,
            (limit,),
        )
        for target_path, tab_url, start_time, end_time, state, total_bytes in cur.fetchall():
            ts_utc = _webkit_to_utc(start_time)
            records.append(
                _envelope(
                    case_id, browser, browser_version, profile_name, profile_path,
                    "downloads", "History", ts_utc,
                    {
                        "target_path": target_path,
                        "source_url": tab_url,
                        "start_time_utc": ts_utc,
                        "end_time_utc": _webkit_to_utc(end_time),
                        "state": state,
                        "total_bytes": total_bytes,
                    },
                    source_sha256,
                )
            )
    finally:
        conn.close()
    return records


def parse_chromium_bookmarks(
    acquired_json_path: str,
    case_id: str,
    browser: str,
    browser_version: str,
    profile_name: str,
    profile_path: str,
    source_sha256: str,
) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    data = json.loads(Path(acquired_json_path).read_text(encoding="utf-8", errors="ignore"))

    def _walk(node: Dict[str, Any], folder: str) -> None:
        node_type = node.get("type")
        if node_type == "url":
            ts_utc = _webkit_to_utc(node.get("date_added"))
            records.append(
                _envelope(
                    case_id, browser, browser_version, profile_name, profile_path,
                    "bookmarks", "Bookmarks", ts_utc,
                    {
                        "folder": folder,
                        "name": node.get("name"),
                        "url": node.get("url"),
                        "date_added_raw": node.get("date_added"),
                    },
                    source_sha256,
                )
            )
        elif node_type == "folder":
            sub_folder = f"{folder}/{node.get('name', '')}".strip("/")
            for child in node.get("children", []):
                _walk(child, sub_folder)

    for root_name, root_node in data.get("roots", {}).items():
        if isinstance(root_node, dict):
            _walk(root_node, root_name)

    return records


def parse_chromium_cookies_metadata(
    acquired_db_path: str,
    case_id: str,
    browser: str,
    browser_version: str,
    profile_name: str,
    profile_path: str,
    source_sha256: str,
    limit: int = 500,
) -> List[Dict[str, Any]]:
    """Metadata-only cookie & session ID parser. Never selects or exports cookie values."""
    records: List[Dict[str, Any]] = []
    conn = sqlite3.connect(f"file:{acquired_db_path}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT host_key, name, path, creation_utc, expires_utc, last_access_utc, is_secure, is_httponly
            FROM cookies
            ORDER BY last_access_utc DESC
            LIMIT ?
            """,
            (limit,),
        )
        for host_key, name, path, creation_utc, expires_utc, last_access_utc, is_secure, is_httponly in cur.fetchall():
            ts_utc = _webkit_to_utc(last_access_utc)
            is_session_cookie = not bool(expires_utc)
            records.append(
                _envelope(
                    case_id, browser, browser_version, profile_name, profile_path,
                    "cookies_metadata", "Cookies", ts_utc,
                    {
                        "host_key": host_key,
                        "name": name,
                        "path": path,
                        "creation_utc": _webkit_to_utc(creation_utc),
                        "expires_utc": _webkit_to_utc(expires_utc),
                        "is_secure": bool(is_secure),
                        "is_httponly": bool(is_httponly),
                        "is_session_cookie": is_session_cookie,
                        "is_likely_session_id": _is_likely_session_id(name),
                    },
                    source_sha256,
                )
            )
    finally:
        conn.close()
    return records


def parse_chromium_login_metadata(
    acquired_db_path: str,
    case_id: str,
    browser: str,
    browser_version: str,
    profile_name: str,
    profile_path: str,
    source_sha256: str,
) -> List[Dict[str, Any]]:
    """Presence/metadata-only login parser. Never reads password_value."""
    records: List[Dict[str, Any]] = []
    conn = sqlite3.connect(f"file:{acquired_db_path}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        cur.execute("SELECT origin_url, date_created FROM logins")
        rows = cur.fetchall()
        records.append(
            _envelope(
                case_id, browser, browser_version, profile_name, profile_path,
                "login_data_summary", "Login Data",
                datetime.datetime.now(datetime.timezone.utc).isoformat(),
                {
                    "saved_login_count": len(rows),
                    "origins": sorted({r[0] for r in rows if r[0]}),
                    "passwords_extracted": False,
                },
                source_sha256,
            )
        )
    finally:
        conn.close()
    return records