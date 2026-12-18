from pathlib import Path
from typing import Any, Dict, List

from core.forensic_copy import compute_sha256


def verify_manifest_hashes(acquisition_manifest: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Re-compute SHA-256 for every acquired file in the manifest and verify integrity."""
    results: List[Dict[str, Any]] = []

    for entry in acquisition_manifest:
        dest = entry.get("destination_path")
        expected = entry.get("acquired_sha256")
        if not dest or not expected or entry.get("acquisition_status") != "acquired":
            continue

        p = Path(dest)
        if not p.exists():
            results.append({
                "destination_path": dest,
                "expected_sha256": expected,
                "actual_sha256": None,
                "integrity_ok": False,
                "status": "missing_copy",
            })
            continue

        actual = compute_sha256(str(p))
        ok = actual == expected
        results.append({
            "destination_path": dest,
            "expected_sha256": expected,
            "actual_sha256": actual,
            "integrity_ok": ok,
            "status": "verified" if ok else "mismatch",
        })

    return results


def generate_hash_summary(acquisition_manifest: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Return aggregate counts for hash verification across the acquisition manifest."""
    checks = verify_manifest_hashes(acquisition_manifest)
    verified = sum(1 for c in checks if c["integrity_ok"])
    failed = len(checks) - verified
    return {
        "total_checked": len(checks),
        "verified_count": verified,
        "failed_count": failed,
        "all_verified": failed == 0,
        "details": checks,
    }
