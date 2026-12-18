import datetime
import os
from pathlib import Path
from typing import Dict, List, Any

# Expected artefacts mapped by browser family
CHROMIUM_ARTEFACTS: Dict[str, List[str]] = {
    "history": ["History"],
    "downloads": ["History"],
    "bookmarks": ["Bookmarks"],
    "cookies": ["Network/Cookies", "Cookies"],
    "login_data": ["Login Data"],
    "autofill": ["Web Data"],
    "preferences": ["Preferences"],
    "extensions": ["Extensions"],
    "sessions": ["Sessions"],
    "cache": ["Cache/Cache_Data", "Cache"],
}

FIREFOX_ARTEFACTS: Dict[str, List[str]] = {
    "history": ["places.sqlite"],
    "downloads": ["places.sqlite"],
    "bookmarks": ["places.sqlite"],
    "cookies": ["cookies.sqlite"],
    "login_data": ["logins.json", "key4.db"],
    "autofill": ["formhistory.sqlite"],
    "preferences": ["prefs.js"],
    "extensions": ["extensions.json"],
    "sessions": ["sessionstore-backups"],
    "cache": ["cache2"],
}


def inspect_sqlite_companions(file_path: str) -> List[Dict[str, Any]]:
    """Detect SQLite companion files (-wal, -shm, -journal) alongside a database."""
    companions: List[Dict[str, Any]] = []
    base = Path(file_path)
    for suffix in ("-wal", "-shm", "-journal"):
        comp = Path(f"{base}{suffix}")
        if comp.exists() and comp.is_file():
            try:
                stat = comp.stat()
                companions.append({
                    "companion_name": comp.name,
                    "companion_path": str(comp),
                    "size_bytes": stat.st_size,
                    "modified_utc": datetime.datetime.fromtimestamp(
                        stat.st_mtime, tz=datetime.timezone.utc
                    ).isoformat(),
                    "access_status": "accessible" if os.access(comp, os.R_OK) else "restricted",
                })
            except OSError:
                companions.append({
                    "companion_name": comp.name,
                    "companion_path": str(comp),
                    "size_bytes": None,
                    "modified_utc": None,
                    "access_status": "error",
                })
    return companions


def _check_access(path: Path) -> str:
    if not path.exists():
        return "missing"
    try:
        if path.is_file():
            with open(path, "rb"):
                return "accessible"
        next(path.iterdir(), None)
        return "accessible"
    except PermissionError:
        return "locked_or_permission_denied"
    except OSError as exc:
        return f"error: {exc.__class__.__name__}"


def list_artefacts(browser_name: str, profile_path: str) -> List[Dict[str, Any]]:
    """List expected artefacts for a profile with size, timestamps, access status, and SQLite companions."""
    is_firefox = "firefox" in browser_name.lower()
    artefact_map = FIREFOX_ARTEFACTS if is_firefox else CHROMIUM_ARTEFACTS
    root = Path(profile_path)
    results: List[Dict[str, Any]] = []

    for artefact_type, rel_candidates in artefact_map.items():
        found_any = False
        for rel in rel_candidates:
            target = root / rel
            if target.exists():
                found_any = True
                try:
                    stat = target.stat()
                    size_bytes = stat.st_size if target.is_file() else None
                    modified_utc = datetime.datetime.fromtimestamp(
                        stat.st_mtime, tz=datetime.timezone.utc
                    ).isoformat()
                except OSError:
                    size_bytes = None
                    modified_utc = None

                companions = inspect_sqlite_companions(str(target)) if target.is_file() else []
                results.append({
                    "artefact_type": artefact_type,
                    "relative_path": rel,
                    "source_path": str(target),
                    "is_directory": target.is_dir(),
                    "exists": True,
                    "size_bytes": size_bytes,
                    "modified_utc": modified_utc,
                    "access_status": _check_access(target),
                    "sqlite_companions": companions,
                })

        if not found_any:
            results.append({
                "artefact_type": artefact_type,
                "relative_path": rel_candidates[0],
                "source_path": str(root / rel_candidates[0]),
                "is_directory": False,
                "exists": False,
                "size_bytes": None,
                "modified_utc": None,
                "access_status": "missing",
                "sqlite_companions": [],
            })

    return results


def inventory_profile(browser_name: str, profile_name: str, profile_path: str) -> Dict[str, Any]:
    """Generate a complete artefact inventory record for a single browser profile."""
    artefacts = list_artefacts(browser_name, profile_path)
    present_count = sum(1 for a in artefacts if a["exists"])
    return {
        "browser_name": browser_name,
        "profile_name": profile_name,
        "profile_path": profile_path,
        "inventory_time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total_expected": len(artefacts),
        "total_present": present_count,
        "artefacts": artefacts,
    }