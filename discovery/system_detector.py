import datetime
import getpass
import os
import platform
import sys
from pathlib import Path
from typing import Dict, Any

try:
    import psutil
except ImportError:
    psutil = None

if sys.platform == "win32":
    import winreg
else:
    winreg = None


def _get_utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def get_windows_build() -> Dict[str, str]:
    """Read Windows edition, release, version, and build number safely."""
    build_info = {
        "edition": platform.platform(),
        "version": platform.version(),
        "release": platform.release(),
        "current_build": "Unknown",
        "ubr": "Unknown",
        "display_version": "Unknown",
    }

    if winreg is None:
        return build_info

    try:
        key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as key:
            for reg_name, dict_key in [
                ("ProductName", "edition"),
                ("CurrentBuildNumber", "current_build"),
                ("UBR", "ubr"),
                ("DisplayVersion", "display_version"),
            ]:
                try:
                    value, _ = winreg.QueryValueEx(key, reg_name)
                    build_info[dict_key] = str(value)
                except FileNotFoundError:
                    continue
    except OSError:
        pass

    return build_info


def get_os_info() -> Dict[str, Any]:
    """Identify operating system details and architecture."""
    win_build = get_windows_build()
    is_64bit = sys.maxsize > 2**32
    return {
        "os_name": platform.system(),
        "os_edition": win_build["edition"],
        "os_release": win_build["release"],
        "os_version": win_build["version"],
        "windows_build": win_build["current_build"],
        "windows_ubr": win_build["ubr"],
        "display_version": win_build["display_version"],
        "architecture_bits": "64-bit" if is_64bit else "32-bit",
    }


def get_machine_info() -> Dict[str, Any]:
    """Collect hostname, processor, and memory details."""
    ram_total_gb = None
    ram_available_gb = None
    cpu_cores_physical = None
    cpu_cores_logical = os.cpu_count()

    if psutil:
        vm = psutil.virtual_memory()
        ram_total_gb = round(vm.total / (1024**3), 2)
        ram_available_gb = round(vm.available / (1024**3), 2)
        cpu_cores_physical = psutil.cpu_count(logical=False)

    return {
        "hostname": platform.node(),
        "machine_architecture": platform.machine(),
        "processor": platform.processor(),
        "cpu_cores_physical": cpu_cores_physical,
        "cpu_cores_logical": cpu_cores_logical,
        "ram_total_gb": ram_total_gb,
        "ram_available_gb": ram_available_gb,
    }


def get_runtime_context() -> Dict[str, Any]:
    """Record current authorized account, profile path, Python version, and time context."""
    now_local = datetime.datetime.now().astimezone()
    now_utc = datetime.datetime.now(datetime.timezone.utc)

    return {
        "current_user": getpass.getuser(),
        "user_domain": os.environ.get("USERDOMAIN", "Unknown"),
        "user_profile_dir": str(Path.home()),
        "python_version": platform.python_version(),
        "python_executable": sys.executable,
        "collection_start_utc": now_utc.isoformat(),
        "local_time": now_local.isoformat(),
        "local_timezone": str(now_local.tzinfo),
    }


def collect_system_profile() -> Dict[str, Any]:
    """Aggregate complete system profile for Phase 1 startup."""
    return {
        "os_info": get_os_info(),
        "machine_info": get_machine_info(),
        "runtime_context": get_runtime_context(),
    }