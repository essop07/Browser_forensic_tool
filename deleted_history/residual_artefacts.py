import datetime
import os
import sqlite3


def _utc_now_iso():
    """Return current UTC timestamp in ISO-8601 format (Python 2.7 / 3.x safe)."""
    return datetime.datetime.utcnow().isoformat() + "Z"


def _make_record(
    case_id,
    browser_name,
    profile_name,
    artefact_type,
    source_file,
    data,
    source_sha256="",
):
    return {
        "case_id": case_id,
        "browser": browser_name,
        "profile_name": profile_name,
        "artefact_type": artefact_type,
        "source_file": source_file,
        "record_timestamp_utc": _utc_now_iso(),
        "record_data": data,
        "source_sha256": source_sha256,
        "acquisition_status": "acquired",
    }


def _open_sqlite_readonly(db_path):
    """Open SQLite in read-only URI mode when supported, with standard fallback."""
    try:
        return sqlite3.connect("file:%s?mode=ro" % db_path, uri=True)
    except (TypeError, sqlite3.OperationalError):
        return sqlite3.connect(db_path)


def parse_chromium_favicons(
    acquired_db_path,
    case_id,
    browser_name,
    profile_name,
    source_sha256="",
    limit=500,
):
    """Extract page URLs retained in Chromium's Favicons database (icon_mapping)."""
    if not acquired_db_path or not os.path.exists(acquired_db_path):
        return []

    records = []
    conn = None
    try:
        conn = _open_sqlite_readonly(acquired_db_path)
        cur = conn.cursor()
        cur.execute("SELECT DISTINCT page_url, icon_id FROM icon_mapping LIMIT ?", (limit,))
        for page_url, icon_id in cur.fetchall():
            records.append(
                _make_record(
                    case_id,
                    browser_name,
                    profile_name,
                    "residual_favicon_url",
                    "Favicons",
                    {"page_url": page_url, "icon_id": icon_id},
                    source_sha256,
                )
            )
    except sqlite3.Error:
        pass
    finally:
        if conn is not None:
            conn.close()
    return records


def parse_chromium_top_sites(
    acquired_db_path,
    case_id,
    browser_name,
    profile_name,
    source_sha256="",
    limit=100,
):
    """Extract URLs and titles retained in Chromium's Top Sites database."""
    if not acquired_db_path or not os.path.exists(acquired_db_path):
        return []

    records = []
    conn = None
    try:
        conn = _open_sqlite_readonly(acquired_db_path)
        cur = conn.cursor()
        cur.execute(
            "SELECT url, title, url_rank FROM top_sites ORDER BY url_rank ASC LIMIT ?",
            (limit,),
        )
        for url, title, rank in cur.fetchall():
            records.append(
                _make_record(
                    case_id,
                    browser_name,
                    profile_name,
                    "residual_top_site",
                    "Top Sites",
                    {"url": url, "title": title, "rank": rank},
                    source_sha256,
                )
            )
    except sqlite3.Error:
        pass
    finally:
        if conn is not None:
            conn.close()
    return records


def parse_network_action_predictor(
    acquired_db_path,
    case_id,
    browser_name,
    profile_name,
    source_sha256="",
    limit=300,
):
    """Extract typed autocomplete URL predictions from Network Action Predictor."""
    if not acquired_db_path or not os.path.exists(acquired_db_path):
        return []

    records = []
    conn = None
    try:
        conn = _open_sqlite_readonly(acquired_db_path)
        cur = conn.cursor()
        cur.execute(
            "SELECT user_text, url, number_of_hits, number_of_misses "
            "FROM network_action_predictor LIMIT ?",
            (limit,),
        )
        for user_text, url, hits, misses in cur.fetchall():
            records.append(
                _make_record(
                    case_id,
                    browser_name,
                    profile_name,
                    "residual_predictor_url",
                    "Network Action Predictor",
                    {
                        "user_text": user_text,
                        "url": url,
                        "hits": hits,
                        "misses": misses,
                    },
                    source_sha256,
                )
            )
    except sqlite3.Error:
        pass
    finally:
        if conn is not None:
            conn.close()
    return records