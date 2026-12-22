"""Indicators that Chromium browsing history may have been cleared.

Drop this file into analysis/. It only reads the *acquired copies* of the
artefacts (never the originals) and returns anomaly dicts in the same shape
the dashboard already shows: {"severity", "category", "description"}.

These are indicators, not proof. Chromium also expires history on its own
after roughly 90 days, and a new or reset profile looks similar.
"""

import datetime as _dt
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

CATEGORY = "possible_history_clearing"
_WEBKIT_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------
def _wk(value: Any) -> Optional[_dt.datetime]:
    """WebKit microseconds since 1601-01-01 -> aware datetime (or None)."""
    try:
        dt = _WEBKIT_EPOCH + _dt.timedelta(microseconds=int(value))
    except (TypeError, ValueError, OverflowError):
        return None
    return dt if 2000 <= dt.year <= 2100 else None


def _connect_ro(path: str) -> sqlite3.Connection:
    uri = Path(path).resolve().as_uri() + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)


def _flag(severity: str, description: str) -> Dict[str, str]:
    return {"severity": severity, "category": CATEGORY, "description": description}


def _fmt(dt: Optional[_dt.datetime]) -> str:
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else "unknown"


# ----------------------------------------------------------------------
# per-artefact readers
# ----------------------------------------------------------------------
def read_history_stats(history_path: str) -> Dict[str, Any]:
    stats: Dict[str, Any] = {}
    con = _connect_ro(history_path)
    try:
        cur = con.cursor()
        stats["pages"] = cur.execute("PRAGMA page_count").fetchone()[0]
        stats["free_pages"] = cur.execute("PRAGMA freelist_count").fetchone()[0]
        stats["visits"] = cur.execute("SELECT COUNT(*) FROM visits").fetchone()[0]
        stats["urls"] = cur.execute("SELECT COUNT(*) FROM urls").fetchone()[0]
        lo, hi = cur.execute("SELECT MIN(visit_time), MAX(visit_time) FROM visits").fetchone()
        stats["first_visit"], stats["last_visit"] = _wk(lo), _wk(hi)
        try:
            row = cur.execute("SELECT seq FROM sqlite_sequence WHERE name='urls'").fetchone()
            stats["urls_seq"] = row[0] if row else None
        except sqlite3.Error:
            stats["urls_seq"] = None
    finally:
        con.close()
    return stats


def read_cookie_stats(cookies_path: str) -> Dict[str, Any]:
    """Metadata only (timestamps/counts). Cookie values are never read."""
    con = _connect_ro(cookies_path)
    try:
        cur = con.cursor()
        count = cur.execute("SELECT COUNT(*) FROM cookies").fetchone()[0]
        created = cur.execute(
            "SELECT MIN(creation_utc) FROM cookies WHERE creation_utc > 0"
        ).fetchone()[0]
        accessed = cur.execute("SELECT MAX(last_access_utc) FROM cookies").fetchone()[0]
    finally:
        con.close()
    return {"count": count, "earliest_created": _wk(created), "latest_access": _wk(accessed)}


def read_last_clear_time(preferences_path: str) -> Optional[_dt.datetime]:
    """browser.last_clear_browsing_data_time (present in many Chromium versions)."""
    try:
        prefs = json.loads(Path(preferences_path).read_text(encoding="utf-8", errors="replace"))
        return _wk(prefs.get("browser", {}).get("last_clear_browsing_data_time"))
    except (OSError, ValueError):
        return None


# ----------------------------------------------------------------------
# analysis of one profile
# ----------------------------------------------------------------------
def analyze_profile(
    history_path: str,
    cookies_path: Optional[str] = None,
    preferences_path: Optional[str] = None,
    label: str = "",
) -> List[Dict[str, str]]:
    tag = f"[{label}] " if label else ""
    flags: List[Dict[str, str]] = []

    try:
        h = read_history_stats(history_path)
    except sqlite3.Error as exc:
        return [_flag("low", f"{tag}History database could not be read ({exc}).")]

    c: Optional[Dict[str, Any]] = None
    if cookies_path:
        try:
            c = read_cookie_stats(cookies_path)
        except sqlite3.Error:
            c = None  # locked/encrypted copy; skip cookie cross-checks

    # 1. Free pages: deleted rows may still be carvable
    if h["pages"] >= 50 and h["free_pages"] / h["pages"] >= 0.25:
        pct = 100 * h["free_pages"] / h["pages"]
        flags.append(_flag(
            "medium",
            f"{tag}{pct:.0f}% of the History file is free pages. Deleted rows may be "
            "recoverable by carving (see sqlite_dissect / free-page parsing).",
        ))

    # 2. URL id counter far ahead of surviving rows
    seq = h.get("urls_seq")
    if seq and seq - h["urls"] > 500 and h["urls"] < seq * 0.5:
        flags.append(_flag(
            "low",
            f"{tag}URL id counter is {seq:,} but only {h['urls']:,} URLs remain; "
            "many rows were deleted (normal expiry or clearing).",
        ))

    # 3. Empty history while the profile shows other activity
    if h["visits"] == 0 and c and c["count"] > 0:
        flags.append(_flag(
            "high",
            f"{tag}History has no visits, yet {c['count']:,} cookies exist "
            f"(latest access {_fmt(c['latest_access'])}).",
        ))

    # 4. Cookies predate history, inside Chromium's normal ~90-day retention
    if c and h["first_visit"] and c["earliest_created"]:
        gap = (h["first_visit"] - c["earliest_created"]).days
        if 7 < gap <= 90:
            flags.append(_flag(
                "medium",
                f"{tag}Earliest cookie ({_fmt(c['earliest_created'])}) is {gap} days older than "
                f"the earliest history entry ({_fmt(h['first_visit'])}), inside the normal "
                "retention window. Consistent with history cleared around the first entry.",
            ))
        elif gap > 90:
            flags.append(_flag(
                "low",
                f"{tag}Earliest cookie is {gap} days older than the earliest history entry. "
                "Usually explained by normal ~90-day history expiry; not an indicator by itself.",
            ))

    # 5. Cookie activity well after the last recorded visit
    if c and h["last_visit"] and c["latest_access"]:
        lag = (c["latest_access"] - h["last_visit"]).days
        if lag > 2:
            flags.append(_flag(
                "medium",
                f"{tag}Cookies were accessed {lag} days after the last recorded visit "
                f"({_fmt(h['last_visit'])}). Browsing may have occurred without being kept "
                "in history (cleared, or private mode).",
            ))

    # 6. Browser's own record of a clear-data action
    if preferences_path:
        cleared = read_last_clear_time(preferences_path)
        if cleared:
            flags.append(_flag(
                "medium",
                f"{tag}Preferences record a 'clear browsing data' action at {_fmt(cleared)}. "
                "This may have been cache or cookies only, so confirm against history gaps.",
            ))

    return flags


# ----------------------------------------------------------------------
# glue for the dashboard / report dict
# ----------------------------------------------------------------------
def _basename(entry: Dict[str, Any]) -> str:
    # Adjust if acquire_case_copy renames files in the workspace.
    src = entry.get("source_path") or entry.get("destination_path") or ""
    return Path(src).name


def detect_history_clearing(report: Dict[str, Any]) -> List[Dict[str, str]]:
    """Run the checks for every Chromium profile in report['acquisition_manifest']."""
    profiles: Dict[tuple, Dict[str, str]] = {}
    for entry in report.get("acquisition_manifest", []):
        if not entry.get("verified") or not entry.get("destination_path"):
            continue
        browser = str(entry.get("browser_name", "unknown"))
        if "firefox" in browser.lower():
            continue  # Firefox uses places.sqlite; not covered here
        key = (browser, str(entry.get("profile_name", "Default")))
        name = _basename(entry)
        if name == "History":
            profiles.setdefault(key, {})["history"] = entry["destination_path"]
        elif name == "Cookies":
            profiles.setdefault(key, {})["cookies"] = entry["destination_path"]
        elif name == "Preferences":
            profiles.setdefault(key, {})["prefs"] = entry["destination_path"]

    results: List[Dict[str, str]] = []
    for (browser, profile), paths in profiles.items():
        if "history" not in paths:
            continue
        results.extend(analyze_profile(
            paths["history"], paths.get("cookies"), paths.get("prefs"),
            label=f"{browser}/{profile}",
        ))
    return results