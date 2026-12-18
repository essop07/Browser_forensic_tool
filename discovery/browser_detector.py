import datetime
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional

from .registry_scanner import read_browser_registry_entries

# Extensible browser definitions
BROWSER_DEFS: Dict[str, List[tuple]] = {
    "Google Chrome": [
        (r"%ProgramFiles%\Google\Chrome\Application\chrome.exe", "machine"),
        (r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe", "machine"),
        (r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe", "user"),
    ],
    "Microsoft Edge": [
        (r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe", "machine"),
        (r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe", "machine"),
        (r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe", "user"),
    ],
    "Brave": [
        (r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe", "machine"),
        (r"%ProgramFiles(x86)%\BraveSoftware\Brave-Browser\Application\brave.exe", "machine"),
        (r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe", "user"),
    ],
    "Mozilla Firefox": [
        (r"%ProgramFiles%\Mozilla Firefox\firefox.exe", "machine"),
        (r"%ProgramFiles(x86)%\Mozilla Firefox\firefox.exe", "machine"),
        (r"%LOCALAPPDATA%\Mozilla Firefox\firefox.exe", "user"),
    ],
    "Opera": [
        (r"%LOCALAPPDATA%\Programs\Opera\opera.exe", "user"),
        (r"%ProgramFiles%\Opera\opera.exe", "machine"),
    ],
    "Vivaldi": [
        (r"%LOCALAPPDATA%\Vivaldi\Application\vivaldi.exe", "user"),
        (r"%ProgramFiles%\Vivaldi\Application\vivaldi.exe", "machine"),
    ],
}


def get_browser_version(executable_path: str) -> str:
    """Safely retrieve browser version on Windows via PowerShell FileVersionInfo or application.ini."""
    exe = Path(executable_path)
    if not exe.exists():
        return "Unknown"

    # For Firefox, check application.ini first (fast, non-executing)
    app_ini = exe.parent / "application.ini"
    if app_ini.exists():
        try:
            for line in app_ini.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("Version="):
                    return line.split("=", 1)[1].strip()
        except OSError:
            pass

    # For Chromium browsers, check version-named subdirectories next to the executable
    try:
        for child in exe.parent.iterdir():
            if child.is_dir() and child.name[0].isdigit() and "." in child.name:
                return child.name
    except OSError:
        pass

    # Fallback: read PE FileVersion via PowerShell without running the browser
    if sys.platform == "win32":
        try:
            cmd = [
                "powershell",
                "-NoProfile",
                "-Command",
                f"(Get-Item -LiteralPath '{executable_path}').VersionInfo.ProductVersion",
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            ver = res.stdout.strip()
            if ver:
                return ver
        except (subprocess.SubprocessError, OSError):
            pass

    return "Unknown"


def find_browser_executable(browser_name: str) -> Optional[str]:
    """Return the first existing executable path for a given browser name."""
    for raw_path, _scope in BROWSER_DEFS.get(browser_name, []):
        expanded = os.path.expandvars(raw_path)
        if Path(expanded).exists():
            return expanded
    return None


def detect_installed_browsers() -> List[Dict[str, str]]:
    """
    Detect installed browsers using both Windows Registry entries and
    known installation directories. Deduplicates by normalized executable path.
    """
    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    seen_paths = set()
    detected: List[Dict[str, str]] = []

    # 1. Check Windows Registry first (catches custom/non-default install paths)
    for entry in read_browser_registry_entries():
        exe_path = entry["executable_path"]
        norm_key = os.path.normcase(os.path.normpath(exe_path))
        if norm_key in seen_paths:
            continue
        exists = Path(exe_path).exists()
        if not exists:
            continue

        seen_paths.add(norm_key)
        version = entry.get("detected_version") or "Unknown"
        if version == "Unknown":
            version = get_browser_version(exe_path)

        detected.append({
            "browser_name": entry["browser_name"],
            "detected_version": version,
            "executable_path": exe_path,
            "install_scope": entry["install_scope"],
            "discovery_method": entry["discovery_method"],
            "exists": True,
            "access_status": "accessible" if os.access(exe_path, os.R_OK) else "restricted",
            "detection_time_utc": now_utc,
        })

    # 2. Check standard known paths
    for browser_name, candidates in BROWSER_DEFS.items():
        for raw_path, scope in candidates:
            expanded = os.path.normpath(os.path.expandvars(raw_path))
            norm_key = os.path.normcase(expanded)
            if norm_key in seen_paths:
                continue
            if Path(expanded).exists():
                seen_paths.add(norm_key)
                detected.append({
                    "browser_name": browser_name,
                    "detected_version": get_browser_version(expanded),
                    "executable_path": expanded,
                    "install_scope": scope,
                    "discovery_method": "known_path_scan",
                    "exists": True,
                    "access_status": "accessible" if os.access(expanded, os.R_OK) else "restricted",
                    "detection_time_utc": now_utc,
                })

    return detected