import datetime
import re
import subprocess
import sys


def _utc_now_iso():
    """Return current UTC timestamp in ISO-8601 format (Python 2.7 / 3.x safe)."""
    return datetime.datetime.utcnow().isoformat() + "Z"


def collect_windows_dns_cache(case_id):
    """
    Read-only capture of the Windows DNS resolver cache via ipconfig /displaydns.
    Compatible with Windows XP through Windows 11 and older Python versions.
    """
    if sys.platform != "win32":
        return []

    now_utc = _utc_now_iso()
    output = ""
    try:
        proc = subprocess.Popen(
            ["ipconfig", "/displaydns"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        stdout_bytes, _stderr_bytes = proc.communicate()
        if isinstance(stdout_bytes, bytes):
            output = stdout_bytes.decode("utf-8", "ignore")
        else:
            output = stdout_bytes or ""
    except (OSError, IOError):
        return []

    records = []
    seen = set()
    for match in re.finditer(r"Record Name\s*\.+\s*:\s*(\S+)", output):
        domain = match.group(1).strip()
        if domain and domain not in seen:
            seen.add(domain)
            records.append({
                "case_id": case_id,
                "browser": "Windows OS",
                "profile_name": "System",
                "artefact_type": "windows_dns_cache",
                "source_file": "ipconfig /displaydns",
                "record_timestamp_utc": now_utc,
                "record_data": {
                    "domain": domain,
                    "note": "Includes recent domains resolved by browsers (even in private/incognito mode).",
                },
                "source_sha256": "",
                "acquisition_status": "captured",
            })

    return records