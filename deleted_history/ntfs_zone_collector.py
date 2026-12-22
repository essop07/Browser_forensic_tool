import datetime
import io
import os
import sys


def _utc_now_iso():
    """Return current UTC timestamp in ISO-8601 format (Python 2.7 / 3.x safe)."""
    return datetime.datetime.utcnow().isoformat() + "Z"


def collect_zone_identifier_ads(case_id, target_dir=""):
    """
    Read-only check for NTFS Zone.Identifier Alternate Data Streams on downloaded files.
    Preserves HostUrl and ReferrerUrl even if browser Downloads history was deleted.
    """
    if sys.platform != "win32":
        return []

    if target_dir:
        scan_dir = target_dir
    else:
        scan_dir = os.path.join(os.path.expanduser("~"), "Downloads")

    if not os.path.exists(scan_dir) or not os.path.isdir(scan_dir):
        return []

    now_utc = _utc_now_iso()
    dir_name = os.path.basename(os.path.normpath(scan_dir)) or "Downloads"
    records = []

    try:
        entries = os.listdir(scan_dir)
    except (OSError, IOError):
        return []

    for filename in entries:
        item_path = os.path.join(scan_dir, filename)
        if not os.path.isfile(item_path):
            continue

        ads_path = "%s:Zone.Identifier" % item_path
        try:
            f = io.open(ads_path, "r", encoding="utf-8", errors="ignore")
            try:
                content = f.read()
            finally:
                f.close()
        except (OSError, IOError):
            continue

        zone_data = {}
        for line in content.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                zone_data[k.strip()] = v.strip()

        if zone_data:
            records.append({
                "case_id": case_id,
                "browser": "Windows NTFS",
                "profile_name": dir_name,
                "artefact_type": "ntfs_zone_identifier",
                "source_file": filename,
                "record_timestamp_utc": now_utc,
                "record_data": {
                    "file_path": item_path,
                    "zone_id": zone_data.get("ZoneId", ""),
                    "host_url": zone_data.get("HostUrl", ""),
                    "referrer_url": zone_data.get("ReferrerUrl", ""),
                },
                "source_sha256": "",
                "acquisition_status": "captured",
            })

    return records