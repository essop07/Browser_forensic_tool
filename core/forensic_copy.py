import datetime
import hashlib
import shutil
from pathlib import Path
from typing import Dict, Any, List


def compute_sha256(file_path: str, chunk_size: int = 65536) -> str:
    """Compute SHA-256 hex digest of a file without loading it entirely into RAM."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def check_read_only_access(source_path: str) -> Dict[str, Any]:
    """Verify whether the source artefact can be opened for read-only acquisition."""
    p = Path(source_path)
    if not p.exists():
        return {"readable": False, "reason": "missing"}
    if p.is_dir():
        return {"readable": True, "reason": "directory"}
    try:
        with open(p, "rb"):
            return {"readable": True, "reason": "ok"}
    except PermissionError:
        return {"readable": False, "reason": "permission_denied_or_locked"}
    except OSError as exc:
        return {"readable": False, "reason": f"os_error: {exc}"}


def acquire_case_copy(
    case_id: str,
    browser_name: str,
    profile_name: str,
    source_path: str,
    workspace_root: str = "case_workspace",
    companions: List[Dict[str, Any]] | None = None,
) -> Dict[str, Any]:
    """
    Copy an authorized source file (and any SQLite companions) into the case workspace.
    Preserves timestamps via shutil.copy2 and records SHA-256 verification.
    """
    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    src = Path(source_path)
    access = check_read_only_access(source_path)

    manifest_entry: Dict[str, Any] = {
        "case_id": case_id,
        "browser": browser_name,
        "profile_name": profile_name,
        "source_path": str(src),
        "destination_path": None,
        "acquisition_time_utc": now_utc,
        "source_sha256": None,
        "acquired_sha256": None,
        "verified": False,
        "acquisition_status": "failed",
        "error": None,
        "companions_acquired": [],
    }

    if not access["readable"] or src.is_dir():
        manifest_entry["error"] = access["reason"]
        manifest_entry["acquisition_status"] = (
            "skipped_directory" if src.is_dir() else "access_error"
        )
        return manifest_entry

    safe_browser = browser_name.replace(" ", "_")
    safe_profile = profile_name.replace(" ", "_")
    dest_dir = Path(workspace_root) / case_id / safe_browser / safe_profile
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_file = dest_dir / src.name

    try:
        src_hash = compute_sha256(str(src))
        shutil.copy2(str(src), str(dest_file))
        dest_hash = compute_sha256(str(dest_file))

        manifest_entry["destination_path"] = str(dest_file)
        manifest_entry["source_sha256"] = src_hash
        manifest_entry["acquired_sha256"] = dest_hash
        manifest_entry["verified"] = src_hash == dest_hash
        manifest_entry["acquisition_status"] = "acquired" if src_hash == dest_hash else "hash_mismatch"

        # Acquire SQLite companions (-wal, -shm, -journal) when present
        for comp in companions or []:
            comp_src = Path(comp["companion_path"])
            if comp_src.exists() and comp_src.is_file():
                comp_dest = dest_dir / comp_src.name
                try:
                    c_src_hash = compute_sha256(str(comp_src))
                    shutil.copy2(str(comp_src), str(comp_dest))
                    c_dest_hash = compute_sha256(str(comp_dest))
                    manifest_entry["companions_acquired"].append({
                        "companion_name": comp_src.name,
                        "destination_path": str(comp_dest),
                        "sha256": c_dest_hash,
                        "verified": c_src_hash == c_dest_hash,
                    })
                except OSError as exc:
                    manifest_entry["companions_acquired"].append({
                        "companion_name": comp_src.name,
                        "error": str(exc),
                        "verified": False,
                    })

    except OSError as exc:
        manifest_entry["error"] = str(exc)
        manifest_entry["acquisition_status"] = "copy_error"

    return manifest_entry


def verify_acquired_copy(destination_path: str, expected_sha256: str) -> bool:
    """Re-hash an acquired copy and confirm it matches the manifest SHA-256."""
    p = Path(destination_path)
    if not p.exists() or not p.is_file():
        return False
    return compute_sha256(str(p)) == expected_sha256