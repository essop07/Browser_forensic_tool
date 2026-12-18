from typing import Any, Dict, List


def detect_anomalies(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Identify potential anomalies/limitations as indicators requiring corroboration:
    - Failed/locked acquisitions
    - Hash mismatches
    - Executable downloads (not executed)
    - SQLite companion files (-wal/-shm) present during live collection
    """
    indicators: List[Dict[str, Any]] = []

    # 1. Acquisition failures or hash mismatches
    for entry in report.get("acquisition_manifest", []):
        status = entry.get("acquisition_status")
        if status not in ("acquired", "skipped_directory"):
            indicators.append({
                "severity": "medium",
                "category": "acquisition_limitation",
                "description": f"Could not acquire {entry.get('source_path')} ({status}: {entry.get('error')})",
                "browser": entry.get("browser"),
                "profile_name": entry.get("profile_name"),
                "corroboration_note": "Indicator only; file may have been locked by a running browser process.",
            })
        elif entry.get("verified") is False:
            indicators.append({
                "severity": "high",
                "category": "hash_mismatch",
                "description": f"SHA-256 mismatch on acquired copy {entry.get('destination_path')}",
                "browser": entry.get("browser"),
                "profile_name": entry.get("profile_name"),
                "corroboration_note": "Requires re-acquisition and verification.",
            })

    # 2. Live SQLite WAL/SHM companions detected
    for inv in report.get("artefact_inventories", []):
        for artefact in inv.get("artefacts", []):
            companions = artefact.get("sqlite_companions", [])
            if companions:
                names = ", ".join(c["companion_name"] for c in companions)
                indicators.append({
                    "severity": "info",
                    "category": "sqlite_companions_present",
                    "description": f"SQLite companion file(s) ({names}) found alongside {artefact.get('relative_path')}.",
                    "browser": inv.get("browser_name"),
                    "profile_name": inv.get("profile_name"),
                    "corroboration_note": "Recent uncommitted transactions may exist inside companion files.",
                })

    # 3. Executable/script downloads (metadata-only flag)
    risky_exts = (".exe", ".msi", ".bat", ".ps1", ".vbs", ".scr", ".zip", ".rar")
    for rec in report.get("parsed_records", []):
        if rec.get("artefact_type") != "downloads":
            continue
        target = (rec.get("record_data", {}).get("target_path") or "").lower()
        if target.endswith(risky_exts):
            indicators.append({
                "severity": "low",
                "category": "executable_or_archive_download",
                "description": f"Downloaded file with notable extension: {target}",
                "browser": rec.get("browser"),
                "profile_name": rec.get("profile_name"),
                "timestamp_utc": rec.get("record_timestamp_utc"),
                "corroboration_note": "Indicator only; file was not executed or scanned for malware.",
            })

    return indicators
