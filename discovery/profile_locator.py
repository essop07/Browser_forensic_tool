import datetime
import io
import json
import os

try:
    import configparser
except ImportError:
    import configparser as configparser

PROFILE_ROOTS = {
    "Google Chrome": [r"%LOCALAPPDATA%\Google\Chrome\User Data"],
    "Microsoft Edge": [r"%LOCALAPPDATA%\Microsoft\Edge\User Data"],
    "Brave": [r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data"],
    "Mozilla Firefox": [r"%APPDATA%\Mozilla\Firefox"],
    "Opera": [r"%APPDATA%\Opera Software\Opera Stable"],
    "Vivaldi": [r"%LOCALAPPDATA%\Vivaldi\User Data"],
}

# Common Chromium markers that confirm a directory is an actual user profile
CHROMIUM_PROFILE_MARKERS = ("History", "Preferences", "Bookmarks", "Network")


def _utc_now_iso():
    """Return current UTC timestamp in ISO-8601 format (Python 2.7 / 3.x safe)."""
    return datetime.datetime.utcnow().isoformat() + "Z"


def _get_creation_date_utc(path):
    """Return file/folder creation date (YYYY-MM-DD) in UTC."""
    try:
        ts = os.path.getctime(path)
        return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d")
    except (OSError, ValueError):
        return "Unknown"


def _read_chromium_profile_identity(profile_path, folder_name):
    """
    Read real display name and signed-in email ID from Chromium's Preferences JSON.
    Handles Guest Profile cleanly and falls back to folder_name when unavailable.
    """
    if folder_name == "Guest Profile":
        return {"display_name": "Guest Profile", "email_id": ""}

    prefs_path = os.path.join(profile_path, "Preferences")
    display_name = folder_name
    email_id = ""

    if os.path.exists(prefs_path):
        try:
            f = io.open(prefs_path, "r", encoding="utf-8", errors="ignore")
            try:
                data = json.loads(f.read())
            finally:
                f.close()

            prof = data.get("profile", {})
            if isinstance(prof, dict) and prof.get("name"):
                display_name = prof.get("name")

            accounts = data.get("account_info", [])
            if isinstance(accounts, list) and accounts:
                first = accounts[0]
                if isinstance(first, dict) and first.get("email"):
                    email_id = first.get("email")
        except (OSError, IOError, ValueError, TypeError):
            pass

    return {"display_name": display_name, "email_id": email_id}


def validate_profile_path(profile_path):
    """Check if a profile path exists and is readable without modifying it."""
    exists = os.path.exists(profile_path) and os.path.isdir(profile_path)
    if not exists:
        return {"exists": False, "access_status": "missing"}
    try:
        os.listdir(profile_path)
        return {"exists": True, "access_status": "accessible"}
    except OSError as exc:
        if getattr(exc, "errno", None) == 13:
            return {"exists": True, "access_status": "permission_denied"}
        return {"exists": True, "access_status": "error: %s" % exc.__class__.__name__}


def find_profile_roots(browser_name):
    """Find existing profile root directories for a given browser family."""
    roots = []
    for raw_root in PROFILE_ROOTS.get(browser_name, []):
        expanded = os.path.normpath(os.path.expandvars(raw_root))
        if os.path.exists(expanded):
            roots.append(expanded)
    return roots


def _enumerate_chromium_profiles(browser_name, root_path, now_utc):
    profiles = []

    # Handle single-root browsers like Opera Stable
    if any(os.path.exists(os.path.join(root_path, marker)) for marker in CHROMIUM_PROFILE_MARKERS):
        status = validate_profile_path(root_path)
        identity = _read_chromium_profile_identity(root_path, "Default")
        profiles.append({
            "browser_name": browser_name,
            "profile_root": root_path,
            "profile_name": "Default",
            "display_name": identity["display_name"],
            "email_id": identity["email_id"],
            "creation_date_utc": _get_creation_date_utc(root_path),
            "profile_path": root_path,
            "discovery_method": "single_root_marker_scan",
            "exists": status["exists"],
            "access_status": status["access_status"],
            "detection_time_utc": now_utc,
        })
        return profiles

    try:
        entries = sorted(os.listdir(root_path))
    except OSError:
        return profiles

    for name in entries:
        child = os.path.join(root_path, name)
        if not os.path.isdir(child):
            continue
        is_named_profile = (
            name == "Default" or name.startswith("Profile ") or name == "Guest Profile"
        )
        has_markers = any(
            os.path.exists(os.path.join(child, marker)) for marker in CHROMIUM_PROFILE_MARKERS
        )
        if is_named_profile or has_markers:
            status = validate_profile_path(child)
            identity = _read_chromium_profile_identity(child, name)
            profiles.append({
                "browser_name": browser_name,
                "profile_root": root_path,
                "profile_name": name,
                "display_name": identity["display_name"],
                "email_id": identity["email_id"],
                "creation_date_utc": _get_creation_date_utc(child),
                "profile_path": child,
                "discovery_method": "chromium_directory_scan",
                "exists": status["exists"],
                "access_status": status["access_status"],
                "detection_time_utc": now_utc,
            })

    return profiles


def _enumerate_firefox_profiles(browser_name, root_path, now_utc):
    profiles = []
    seen_paths = set()
    ini_path = os.path.join(root_path, "profiles.ini")

    # 1. Parse profiles.ini when present
    if os.path.exists(ini_path):
        cfg = configparser.ConfigParser()
        try:
            try:
                cfg.read(ini_path, encoding="utf-8")
            except TypeError:
                cfg.read(ini_path)

            for section in cfg.sections():
                if not section.startswith("Profile"):
                    continue
                name = cfg.get(section, "Name") if cfg.has_option(section, "Name") else section
                rel_flag = cfg.get(section, "IsRelative") if cfg.has_option(section, "IsRelative") else "1"
                raw_path = cfg.get(section, "Path") if cfg.has_option(section, "Path") else ""
                if not raw_path:
                    continue
                full_path = os.path.join(root_path, raw_path) if rel_flag == "1" else raw_path
                norm_path = os.path.normpath(full_path)
                seen_paths.add(os.path.normcase(norm_path))
                status = validate_profile_path(norm_path)
                profiles.append({
                    "browser_name": browser_name,
                    "profile_root": root_path,
                    "profile_name": name,
                    "display_name": name,
                    "email_id": "",
                    "creation_date_utc": _get_creation_date_utc(norm_path),
                    "profile_path": norm_path,
                    "discovery_method": "firefox_profiles_ini",
                    "exists": status["exists"],
                    "access_status": status["access_status"],
                    "detection_time_utc": now_utc,
                })
        except (configparser.Error, OSError):
            pass

    # 2. Fallback scan of Profiles/ folder for unregistered profiles
    profiles_dir = os.path.join(root_path, "Profiles")
    if os.path.exists(profiles_dir):
        try:
            for name in sorted(os.listdir(profiles_dir)):
                child = os.path.join(profiles_dir, name)
                if not os.path.isdir(child):
                    continue
                norm_path = os.path.normpath(child)
                if os.path.normcase(norm_path) in seen_paths:
                    continue
                status = validate_profile_path(norm_path)
                profiles.append({
                    "browser_name": browser_name,
                    "profile_root": root_path,
                    "profile_name": name,
                    "display_name": name,
                    "email_id": "",
                    "creation_date_utc": _get_creation_date_utc(norm_path),
                    "profile_path": norm_path,
                    "discovery_method": "firefox_profiles_dir_scan",
                    "exists": status["exists"],
                    "access_status": status["access_status"],
                    "detection_time_utc": now_utc,
                })
        except OSError:
            pass

    return profiles


def enumerate_profiles(browser_name):
    """Locate and validate all profiles for a given browser."""
    now_utc = _utc_now_iso()
    results = []

    for root_path in find_profile_roots(browser_name):
        if browser_name == "Mozilla Firefox":
            results.extend(_enumerate_firefox_profiles(browser_name, root_path, now_utc))
        else:
            results.extend(_enumerate_chromium_profiles(browser_name, root_path, now_utc))

    return results