import os
import re
import sys
from typing import Dict, List

if sys.platform == "win32":
    import winreg
else:
    winreg = None

KNOWN_EXE_MAP = {
    "chrome.exe": "Google Chrome",
    "msedge.exe": "Microsoft Edge",
    "brave.exe": "Brave",
    "firefox.exe": "Mozilla Firefox",
    "opera.exe": "Opera",
    "vivaldi.exe": "Vivaldi",
}


def normalize_registry_path(raw_path: str) -> str:
    """Clean quotes, trailing arguments, and environment variables from registry paths."""
    if not raw_path:
        return ""
    cleaned = raw_path.strip()
    # Handle quoted paths like "C:\Program Files\...\browser.exe" --arg
    if cleaned.startswith('"'):
        match = re.match(r'^"([^"]+)"', cleaned)
        if match:
            cleaned = match.group(1)
    else:
        # Remove icon indices like ",0" or command-line flags
        cleaned = cleaned.split(",")[0].strip()
        if ".exe" in cleaned.lower():
            idx = cleaned.lower().find(".exe")
            cleaned = cleaned[: idx + 4]
    return os.path.expandvars(os.path.normpath(cleaned))


def _scan_app_paths(hive, hive_name: str, subkey_path: str) -> List[Dict[str, str]]:
    results = []
    try:
        with winreg.OpenKey(hive, subkey_path, 0, winreg.KEY_READ) as root:
            num_subkeys = winreg.QueryInfoKey(root)[0]
            for i in range(num_subkeys):
                try:
                    subkey_name = winreg.EnumKey(root, i)
                    exe_lower = subkey_name.lower()
                    if exe_lower in KNOWN_EXE_MAP:
                        with winreg.OpenKey(root, subkey_name, 0, winreg.KEY_READ) as app_key:
                            val, _ = winreg.QueryValueEx(app_key, "")
                            norm_path = normalize_registry_path(str(val))
                            if norm_path:
                                results.append({
                                    "browser_name": KNOWN_EXE_MAP[exe_lower],
                                    "executable_path": norm_path,
                                    "install_scope": "machine" if hive_name == "HKLM" else "user",
                                    "discovery_method": f"registry_app_paths ({hive_name}\\{subkey_path}\\{subkey_name})",
                                })
                except (FileNotFoundError, OSError):
                    continue
    except (FileNotFoundError, OSError):
        pass
    return results


def _scan_uninstall_keys(hive, hive_name: str, subkey_path: str) -> List[Dict[str, str]]:
    results = []
    target_names = tuple(v.lower() for v in KNOWN_EXE_MAP.values())
    try:
        with winreg.OpenKey(hive, subkey_path, 0, winreg.KEY_READ) as root:
            num_subkeys = winreg.QueryInfoKey(root)[0]
            for i in range(num_subkeys):
                try:
                    subkey_name = winreg.EnumKey(root, i)
                    with winreg.OpenKey(root, subkey_name, 0, winreg.KEY_READ) as entry:
                        try:
                            display_name, _ = winreg.QueryValueEx(entry, "DisplayName")
                        except FileNotFoundError:
                            continue

                        dn_lower = str(display_name).lower()
                        matched_browser = next(
                            (name for name in KNOWN_EXE_MAP.values() if name.lower() in dn_lower),
                            None,
                        )
                        if not matched_browser:
                            continue

                        display_icon = ""
                        display_version = ""
                        try:
                            display_icon, _ = winreg.QueryValueEx(entry, "DisplayIcon")
                        except FileNotFoundError:
                            pass
                        try:
                            display_version, _ = winreg.QueryValueEx(entry, "DisplayVersion")
                        except FileNotFoundError:
                            pass

                        norm_path = normalize_registry_path(str(display_icon))
                        if norm_path and norm_path.lower().endswith(".exe"):
                            results.append({
                                "browser_name": matched_browser,
                                "executable_path": norm_path,
                                "detected_version": str(display_version) if display_version else "Unknown",
                                "install_scope": "machine" if hive_name == "HKLM" else "user",
                                "discovery_method": f"registry_uninstall ({hive_name}\\{subkey_path}\\{subkey_name})",
                            })
                except OSError:
                    continue
    except (FileNotFoundError, OSError):
        pass
    return results


def read_browser_registry_entries() -> List[Dict[str, str]]:
    """Safely read installed browser entries from Windows Registry."""
    if winreg is None:
        return []

    entries: List[Dict[str, str]] = []
    app_paths = [
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
    ]
    uninstall_paths = [
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]

    for hive, hive_name, path in app_paths:
        entries.extend(_scan_app_paths(hive, hive_name, path))

    for hive, hive_name, path in uninstall_paths:
        entries.extend(_scan_uninstall_keys(hive, hive_name, path))

    return entries