"""
Phase 5 Analysis Package
Consumes normalized parsed_records and acquisition_manifest produced by main.py/core.
"""

from .search_extractor import extract_search_queries
from .account_activity import identify_gmail_related_urls, summarize_site_activity
from .anomaly_detector import detect_anomalies as _detect_base_anomalies
from .history_clearing import detect_history_clearing
from .timeline_builder import normalize_timestamps, build_activity_timeline
from .hash_manager import verify_manifest_hashes, generate_hash_summary


def detect_anomalies(report):
    """Base anomaly checks plus cleared-history indicators."""
    anomalies = list(_detect_base_anomalies(report))
    try:
        anomalies.extend(detect_history_clearing(report))
    except Exception as exc:  # never let this check break report generation
        anomalies.append({
            "severity": "low",
            "category": "possible_history_clearing",
            "description": f"History-clearing check failed: {exc}",
        })
    return anomalies


__all__ = [
    "extract_search_queries",
    "identify_gmail_related_urls",
    "summarize_site_activity",
    "detect_anomalies",
    "detect_history_clearing",
    "normalize_timestamps",
    "build_activity_timeline",
    "verify_manifest_hashes",
    "generate_hash_summary",
]