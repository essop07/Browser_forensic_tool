"""
Core Package: Artefact Inventory, Safe Forensic Acquisition,
Browser Parsers (Chromium & Firefox), and Encryption-Status Handler.
"""

from .artefact_inventory import (
    inventory_profile,
    list_artefacts,
    inspect_sqlite_companions,
)
from .forensic_copy import (
    compute_sha256,
    check_read_only_access,
    acquire_case_copy,
    verify_acquired_copy,
)
from .chromium_parser import (
    parse_chromium_history,
    parse_chromium_downloads,
    parse_chromium_bookmarks,
    parse_chromium_cookies_metadata,
    parse_chromium_login_metadata,
)
from .firefox_parser import (
    parse_firefox_history,
    parse_firefox_downloads,
    parse_firefox_bookmarks,
    parse_firefox_cookies_metadata,
)
from .crypto_handler import inspect_encryption_status

__all__ = [
    "inventory_profile",
    "list_artefacts",
    "inspect_sqlite_companions",
    "compute_sha256",
    "check_read_only_access",
    "acquire_case_copy",
    "verify_acquired_copy",
    "parse_chromium_history",
    "parse_chromium_downloads",
    "parse_chromium_bookmarks",
    "parse_chromium_cookies_metadata",
    "parse_chromium_login_metadata",
    "parse_firefox_history",
    "parse_firefox_downloads",
    "parse_firefox_bookmarks",
    "parse_firefox_cookies_metadata",
    "inspect_encryption_status",
]