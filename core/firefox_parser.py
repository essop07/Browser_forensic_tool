import datetime
import sqlite3
from typing import Any, Dict, List, Optional

SESSION_COOKIE_HINTS = (
    "session", "sess", "sid", "jsessionid", "phpsessid",
    "aspsessionid", "auth", "token", "csrf", "xsrf", "jwt",
)


def _prtime_to_utc(microseconds: Optional[int]) -> Optional[str]:
    if not microseconds:
        return None
    try:
        return datetime.datetime.fromtimestamp(
            int(microseconds) / 1_000_000, tz=datetime.timezone.utc
        ).isoformat()
    except (OverflowError, OSError, ValueError):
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


def parse_firefox_history(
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
        try:
            cur.execute(
                """
                SELECT
                    p.url,
                    p.title,
                    p.visit_count,
                    v.visit_date,
                    p_from.url AS from_url,
                    v.visit_type
                FROM moz_historyvisits v
                JOIN moz_places p ON v.place_id = p.id
                LEFT JOIN moz_historyvisits v_from ON v.from_visit = v_from.id
                LEFT JOIN moz_places p_from ON v_from.place_id = p_from.id
                WHERE v.visit_date IS NOT NULL
                ORDER BY v.visit_date DESC
                LIMIT ?
                """,
                (limit,),
            )
            for url, title, visit_count, visit_date, from_url, visit_type in cur.fetchall():
                ts_utc = _prtime_to_utc(visit_date)
                is_redirect = bool(from_url and from_url != url) or visit_type in (5, 6)
                records.append(
                    _envelope(
                        case_id, browser, browser_version, profile_name, profile_path,
                        "history", "places.sqlite", ts_utc,
                        {
                            "url": url,
                            "title": title,
                            "visit_count": visit_count,
                            "original_last_visit_date": visit_date,
                            "original_url": from_url if from_url else url,
                            "redirect_url": url if is_redirect else "",
                            "is_redirect": is_redirect,
                            "visit_type": visit_type,
                        },
                        source_sha256,
                    )
                )
        except sqlite3.Error:
            cur.execute(
                """
                SELECT url, title, visit_count, last_visit_date
                FROM moz_places
                WHERE last_visit_date IS NOT NULL
                ORDER BY last_visit_date DESC
                LIMIT ?
                """,
                (limit,),
            )
            for url, title, visit_count, last_visit_date in cur.fetchall():
                ts_utc = _prtime_to_utc(last_visit_date)
                records.append(
                    _envelope(
                        case_id, browser, browser_version, profile_name, profile_path,
                        "history", "places.sqlite", ts_utc,
                        {
                            "url": url,
                            "title": title,
                            "visit_count": visit_count,
                            "original_last_visit_date": last_visit_date,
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


def parse_firefox_downloads(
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
            SELECT p.url, a.content, a.dateAdded
            FROM moz_annos a
            JOIN moz_places p ON a.place_id = p.id
            ORDER BY a.dateAdded DESC
            LIMIT ?
            """,
            (limit,),
        )
        for url, content, date_added in cur.fetchall():
            ts_utc = _prtime_to_utc(date_added)
            records.append(
                _envelope(
                    case_id, browser, browser_version, profile_name, profile_path,
                    "downloads", "places.sqlite", ts_utc,
                    {
                        "source_url": url,
                        "annotation_content": content,
                        "date_added_raw": date_added,
                    },
                    source_sha256,
                )
            )
    finally:
        conn.close()
    return records


def parse_firefox_bookmarks(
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
            SELECT b.title, p.url, b.dateAdded
            FROM moz_bookmarks b
            JOIN moz_places p ON b.fk = p.id
            WHERE b.type = 1
            ORDER BY b.dateAdded DESC
            LIMIT ?
            """,
            (limit,),
        )
        for title, url, date_added in cur.fetchall():
            ts_utc = _prtime_to_utc(date_added)
            records.append(
                _envelope(
                    case_id, browser, browser_version, profile_name, profile_path,
                    "bookmarks", "places.sqlite", ts_utc,
                    {
                        "title": title,
                        "url": url,
                        "date_added_raw": date_added,
                    },
                    source_sha256,
                )
            )
    finally:
        conn.close()
    return records


def parse_firefox_cookies_metadata(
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
            SELECT host, name, path, creationTime, expiry, lastAccessed, isSecure, isHttpOnly
            FROM moz_cookies
            ORDER BY lastAccessed DESC
            LIMIT ?
            """,
            (limit,),
        )
        for host, name, path, creation_time, expiry, last_accessed, is_secure, is_httponly in cur.fetchall():
            ts_utc = _prtime_to_utc(last_accessed)
            is_session_cookie = not bool(expiry)
            records.append(
                _envelope(
                    case_id, browser, browser_version, profile_name, profile_path,
                    "cookies_metadata", "cookies.sqlite", ts_utc,
                    {
                        "host": host,
                        "name": name,
                        "path": path,
                        "creation_utc": _prtime_to_utc(creation_time),
                        "expiry_epoch": expiry,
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