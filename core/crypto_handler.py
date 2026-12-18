import json
from pathlib import Path
from typing import Dict, Any


def inspect_encryption_status(browser_name: str, profile_path: str) -> Dict[str, Any]:
    """
    Report encryption-protection indicators for a browser profile.
    Does NOT extract, decrypt, or expose master keys, passwords, or session tokens.
    """
    root = Path(profile_path)
    is_firefox = "firefox" in browser_name.lower()

    if is_firefox:
        key4_exists = (root / "key4.db").exists()
        logins_exists = (root / "logins.json").exists()
        return {
            "browser_name": browser_name,
            "profile_path": profile_path,
            "encryption_scheme": "NSS / key4.db" if key4_exists else "unknown_or_none",
            "key_store_present": key4_exists,
            "login_store_present": logins_exists,
            "secret_extraction_performed": False,
            "notes": "Metadata-only check; credentials and keys are not decrypted.",
        }

    # Chromium-based browsers store encrypted_key indicator in parent "Local State"
    local_state = root.parent / "Local State"
    dpapi_indicator = False
    if local_state.exists():
        try:
            data = json.loads(local_state.read_text(encoding="utf-8", errors="ignore"))
            dpapi_indicator = bool(data.get("os_crypt", {}).get("encrypted_key"))
        except (json.JSONDecodeError, OSError):
            dpapi_indicator = False

    return {
        "browser_name": browser_name,
        "profile_path": profile_path,
        "encryption_scheme": "DPAPI / os_crypt" if dpapi_indicator else "unknown_or_none",
        "key_store_present": dpapi_indicator,
        "login_store_present": (root / "Login Data").exists(),
        "secret_extraction_performed": False,
        "notes": "Metadata-only check; passwords and cookie values are not decrypted.",
    }