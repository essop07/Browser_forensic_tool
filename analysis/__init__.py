"""
Phase 5 Analysis Package
Consumes normalized parsed_records and acquisition_manifest produced by main.py/core.
"""

from .search_extractor import extract_search_queries
from .account_activity import identify_gmail_related_urls, summarize_site_activity
from .anomaly_detector import detect_anomalies
from .timeline_builder import normalize_timestamps, build_activity_timeline
from .hash_manager import verify_manifest_hashes, generate_hash_summary

__all__ = [
    "extract_search_queries",
    "identify_gmail_related_urls",
    "summarize_site_activity",
    "detect_anomalies",
    "normalize_timestamps",
    "build_activity_timeline",
    "verify_manifest_hashes",
    "generate_hash_summary",
]
