import configparser
import datetime
import os
from pathlib import Path
from typing import Dict, List

PROFILE_ROOTS: Dict[str, List[str]] = {
    "Google Chrome": [r"%LOCALAPPDATA%\Google\Chrome\User Data"],
    "Microsoft Edge": [r"%LOCALAPPDATA%\Microsoft\Edge\User Data"],
    "Brave": [r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data"],
    "Mozilla Firefox": [r"%APPDATA%\Mozilla\Firefox"],
    "Opera": [r"%APPDATA%\Opera Software\Opera Stable"],
    "Vivaldi": [r"%LOCALAPPDATA%\Vivaldi\User Data"],
}

# Common Chromium markers that confirm a directory is an actual user profile
CHROMIUM_PROFILE_MARKERS = ("History", "Preferences", "Bookmarks", "Network")


def validate_profile_path(profile_path: str) -> Dict[str, object]:
    """Check if a profile path exists and is readable without modifying it."""
    path_obj = Path(profile_path)
    exists = path_obj.exists() and path_obj.is_dir()
    if not exists:
        return {"exists": False, "access_status": "missing"}
    try:
        # Attempt a read-only directory listing to verify access
        next(path_obj.iterdir(), None)
        return {"exists": True, "access_status": "accessible"}
    except PermissionError:
        return {"exists": True, "access_status": "permission_denied"}
    except OSError as exc:
        return {"exists": True, "access_status": f"error: {exc.__class__.__name__}"}


def find_profile_roots(browser_name: str) -> List[str]:
    """Find existing profile root directories for a given browser family."""
    roots = []
    for raw_root in PROFILE_ROOTS.get(browser_name, []):
        expanded = os.path.normpath(os.path.expandvars(raw_root))
        if Path(expanded).exists():
            roots.append(expanded)
    return roots


def _enumerate_chromium_profiles(browser_name: str, root_path: str, now_utc: str) -> List[Dict[str, object]]:
    profiles = []
    root = Path(root_path)

    # Handle single-root browsers like Opera Stable
    if any((root / marker).exists() for marker in CHROMIUM_PROFILE_MARKERS):
        status = validate_profile_path(str(root))
        profiles.append({
            "browser_name": browser_name,
            "profile_root": root_path,
            "profile_name": "Default",
            "profile_path": str(root),
            "discovery_method": "single_root_marker_scan",
            "exists": status["exists"],
            "access_status": status["access_status"],
            "detection_time_utc": now_utc,
        })
        return profiles

    try:
        for child in sorted(root.iterdir()):
            if not child.is_dir():
                continue
            name = child.name
            is_named_profile = name == "Default" or name.startswith("Profile ") or name == "Guest Profile"
            has_markers = any((child / marker).exists() for marker in CHROMIUM_PROFILE_MARKERS)
            if is_named_profile or has_markers:
                status = validate_profile_path(str(child))
                profiles.append({
                    "browser_name": browser_name,
                    "profile_root": root_path,
                    "profile_name": name,
                    "profile_path": str(child),
                    "discovery_method": "chromium_directory_scan",
                    "exists": status["exists"],
                    "access_status": status["access_status"],
                    "detection_time_utc": now_utc,
                })
    except PermissionError:
        pass

    return profiles


def _enumerate_firefox_profiles(browser_name: str, root_path: str, now_utc: str) -> List[Dict[str, object]]:
    profiles = []
    seen_paths = set()
    root = Path(root_path)
    ini_path = root / "profiles.ini"

    # 1. Parse profiles.ini when present
    if ini_path.exists():
        cfg = configparser.ConfigParser()
        try:
            cfg.read(ini_path, encoding="utf-8")
            for section in cfg.sections():
                if not section.startswith("Profile"):
                    continue
                name = cfg.get(section, "Name", fallback=section)
                rel_flag = cfg.get(section, "IsRelative", fallback="1")
                raw_path = cfg.get(section, "Path", fallback="")
                if not raw_path:
                    continue
                full_path = (root / raw_path) if rel_flag == "1" else Path(raw_path)
                norm_path = os.path.normpath(str(full_path))
                seen_paths.add(os.path.normcase(norm_path))
                status = validate_profile_path(norm_path)
                profiles.append({
                    "browser_name": browser_name,
                    "profile_root": root_path,
                    "profile_name": name,
                    "profile_path": norm_path,
                    "discovery_method": "firefox_profiles_ini",
                    "exists": status["exists"],
                    "access_status": status["access_status"],
                    "detection_time_utc": now_utc,
                })
        except (configparser.Error, OSError):
            pass

    # 2. Fallback scan of Profiles/ folder for unregistered profiles
    profiles_dir = root / "Profiles"
    if profiles_dir.exists():
        try:
            for child in sorted(profiles_dir.iterdir()):
                if not child.is_dir():
                    continue
                norm_path = os.path.normpath(str(child))
                if os.path.normcase(norm_path) in seen_paths:
                    continue
                status = validate_profile_path(norm_path)
                profiles.append({
                    "browser_name": browser_name,
                    "profile_root": root_path,
                    "profile_name": child.name,
                    "profile_path": norm_path,
                    "discovery_method": "firefox_profiles_dir_scan",
                    "exists": status["exists"],
                    "access_status": status["access_status"],
                    "detection_time_utc": now_utc,
                })
        except PermissionError:
            pass

    return profiles


def enumerate_profiles(browser_name: str) -> List[Dict[str, object]]:
    """Locate and validate all profiles for a given browser."""
    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    results: List[Dict[str, object]] = []

    for root_path in find_profile_roots(browser_name):
        if browser_name == "Mozilla Firefox":
            results.extend(_enumerate_firefox_profiles(browser_name, root_path, now_utc))
        else:
            results.extend(_enumerate_chromium_profiles(browser_name, root_path, now_utc))

    return results