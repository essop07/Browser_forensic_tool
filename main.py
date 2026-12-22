import argparse
import datetime
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from discovery import (
    collect_system_profile,
    detect_installed_browsers,
    enumerate_profiles,
)
from core import (
    inventory_profile,
    acquire_case_copy,
    inspect_encryption_status,
    parse_chromium_history,
    parse_chromium_downloads,
    parse_chromium_bookmarks,
    parse_chromium_cookies_metadata,
    parse_chromium_login_metadata,
    parse_firefox_history,
    parse_firefox_downloads,
    parse_firefox_bookmarks,
    parse_firefox_cookies_metadata,
)
from deleted_history import (
    carve_urls_from_file,
    parse_chromium_favicons,
    parse_chromium_top_sites,
    parse_network_action_predictor,
    collect_windows_dns_cache,
    collect_zone_identifier_ads,
)
from analysis import (
    extract_search_queries,
    identify_gmail_related_urls,
    summarize_site_activity,
    detect_anomalies,
    build_activity_timeline,
    generate_hash_summary,
)
from reporting import (
    redact_record,
    export_timeline_csv,
    export_analysis_json,
    export_html_summary,
)

# artefact_type -> parser, per browser family
CHROMIUM_PARSERS = {
    "history": parse_chromium_history,
    "downloads": parse_chromium_downloads,
    "bookmarks": parse_chromium_bookmarks,
    "cookies": parse_chromium_cookies_metadata,
    "login_data": parse_chromium_login_metadata,
}
FIREFOX_PARSERS = {
    "history": parse_firefox_history,
    "downloads": parse_firefox_downloads,
    "bookmarks": parse_firefox_bookmarks,
    "cookies": parse_firefox_cookies_metadata,
}

# Residual Chromium sibling DBs -> parser function
RESIDUAL_CHROMIUM_DBS = (
    ("Favicons", parse_chromium_favicons),
    ("Top Sites", parse_chromium_top_sites),
    ("Network Action Predictor", parse_network_action_predictor),
)


def _parse_acquired_artefact(
    browser_name: str,
    browser_version: str,
    profile_name: str,
    profile_path: str,
    case_id: str,
    artefact: Dict[str, Any],
    manifest_entry: Dict[str, Any],
    errors: Optional[List[Dict[str, str]]] = None,
) -> List[Dict[str, Any]]:
    """Dispatch a verified acquired copy to the matching Chromium or Firefox parser.

    Parser failures are appended to `errors` (when given) instead of being lost.
    """
    dest_path = manifest_entry.get("destination_path")
    sha256 = manifest_entry.get("acquired_sha256")
    if not dest_path or not sha256 or not manifest_entry.get("verified"):
        return []

    a_type = artefact["artefact_type"]
    parsers = FIREFOX_PARSERS if "firefox" in browser_name.lower() else CHROMIUM_PARSERS
    parser = parsers.get(a_type)
    if parser is None:
        return []

    try:
        return list(
            parser(
                dest_path, case_id, browser_name, browser_version,
                profile_name, profile_path, sha256,
            )
        )
    except Exception as exc:
        message = f"{type(exc).__name__}: {exc}"
        print(f"  [parse failed] {browser_name}/{profile_name} {a_type}: {message}")
        if errors is not None:
            errors.append({
                "browser": browser_name,
                "profile": profile_name,
                "artefact_type": a_type,
                "error": message,
            })
        return []


def _run_deleted_recovery_for_history(
    case_id: str,
    browser_name: str,
    profile_name: str,
    manifest_entry: Dict[str, Any],
    errors: Optional[List[Dict[str, str]]] = None,
) -> List[Dict[str, Any]]:
    """Carve residual URLs from an acquired History / places.sqlite copy and its -wal companion."""
    recovered: List[Dict[str, Any]] = []
    dest_path = manifest_entry.get("destination_path")
    sha256 = manifest_entry.get("acquired_sha256", "")
    if not dest_path:
        return recovered

    targets = [dest_path]
    # Include acquired -wal file if present alongside the copied database
    wal_candidate = dest_path + "-wal"
    if os.path.exists(wal_candidate):
        targets.append(wal_candidate)

    for target in targets:
        try:
            recovered.extend(
                carve_urls_from_file(
                    file_path=target,
                    case_id=case_id,
                    browser_name=browser_name,
                    profile_name=profile_name,
                    source_sha256=sha256,
                )
            )
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            if errors is not None:
                errors.append({
                    "browser": browser_name,
                    "profile": profile_name,
                    "artefact_type": "carved_url",
                    "error": message,
                })
    return recovered


def _run_residual_db_recovery(
    case_id: str,
    browser_name: str,
    profile_name: str,
    profile_path: str,
    workspace_root: str,
    errors: Optional[List[Dict[str, str]]] = None,
) -> List[Dict[str, Any]]:
    """Acquire and parse Chromium sibling databases (Favicons, Top Sites, Network Action Predictor)."""
    if "firefox" in browser_name.lower():
        return []

    recovered: List[Dict[str, Any]] = []
    for db_name, parser_fn in RESIDUAL_CHROMIUM_DBS:
        src_path = os.path.join(profile_path, db_name)
        if not os.path.exists(src_path):
            continue

        try:
            manifest_entry = acquire_case_copy(
                case_id=case_id,
                browser_name=browser_name,
                profile_name=profile_name,
                source_path=src_path,
                workspace_root=workspace_root,
                companions=[],
            )
            dest_path = manifest_entry.get("destination_path")
            sha256 = manifest_entry.get("acquired_sha256", "")
            if dest_path and manifest_entry.get("verified"):
                recovered.extend(
                    parser_fn(
                        acquired_db_path=dest_path,
                        case_id=case_id,
                        browser_name=browser_name,
                        profile_name=profile_name,
                        source_sha256=sha256,
                    )
                )
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            if errors is not None:
                errors.append({
                    "browser": browser_name,
                    "profile": profile_name,
                    "artefact_type": f"residual_{db_name}",
                    "error": message,
                })
    return recovered


def run_pipeline(
    case_id: str,
    do_acquire: bool = False,
    do_parse: bool = False,
    do_recover: bool = False,
    workspace_root: str = "case_workspace",
) -> Dict[str, Any]:
    """Execute Phase 1 (Discovery), Phase 2 (Inventory), and optionally Phases 3-4 + Deleted Recovery."""
    if do_parse or do_recover:
        do_acquire = True  # Always work from verified acquired copies, never live sources

    system_profile = collect_system_profile()
    browsers = detect_installed_browsers()

    browser_inventory: List[Dict[str, Any]] = []
    artefact_inventories: List[Dict[str, Any]] = []
    encryption_reports: List[Dict[str, Any]] = []
    acquisition_manifest: List[Dict[str, Any]] = []
    parsed_records: List[Dict[str, Any]] = []
    deleted_recovery_records: List[Dict[str, Any]] = []
    parse_errors: List[Dict[str, str]] = []

    seen_profiles: Set[Tuple[str, str]] = set()
    acquired_by_source: Dict[str, Dict[str, Any]] = {}
    parsed_keys: Set[Tuple[str, str]] = set()
    carved_sources: Set[str] = set()

    for browser in browsers:
        b_name = browser["browser_name"]
        b_ver = browser["detected_version"]
        profiles = enumerate_profiles(b_name)

        browser_inventory.append({
            **browser,
            "profiles_count": len(profiles),
            "profiles": profiles,
        })

        for profile in profiles:
            p_name = profile["profile_name"]
            p_path = profile["profile_path"]
            if not profile.get("exists"):
                continue

            profile_key = (b_name, p_path)
            if profile_key in seen_profiles:
                continue
            seen_profiles.add(profile_key)

            # Phase 2: Artefact Inventory & Encryption Status
            inv = inventory_profile(b_name, p_name, p_path)
            artefact_inventories.append(inv)
            encryption_reports.append(inspect_encryption_status(b_name, p_path))

            if not do_acquire:
                continue

            for artefact in inv["artefacts"]:
                if not artefact["exists"] or artefact["is_directory"]:
                    continue

                src = artefact["source_path"]

                # Phase 3: Safe Forensic Copy & SHA-256 Verification
                manifest_entry = acquired_by_source.get(src)
                if manifest_entry is None:
                    manifest_entry = acquire_case_copy(
                        case_id=case_id,
                        browser_name=b_name,
                        profile_name=p_name,
                        source_path=src,
                        workspace_root=workspace_root,
                        companions=artefact.get("sqlite_companions", []),
                    )
                    manifest_entry.setdefault("browser_name", b_name)
                    manifest_entry.setdefault("profile_name", p_name)
                    manifest_entry.setdefault("artefact_type", artefact["artefact_type"])
                    manifest_entry.setdefault("source_path", src)
                    acquired_by_source[src] = manifest_entry
                    acquisition_manifest.append(manifest_entry)

                # Phase 4: Parse from verified acquired copy
                parse_key = (src, artefact["artefact_type"])
                if do_parse and manifest_entry.get("verified") and parse_key not in parsed_keys:
                    parsed_keys.add(parse_key)
                    parsed_records.extend(
                        _parse_acquired_artefact(
                            browser_name=b_name,
                            browser_version=b_ver,
                            profile_name=p_name,
                            profile_path=p_path,
                            case_id=case_id,
                            artefact=artefact,
                            manifest_entry=manifest_entry,
                            errors=parse_errors,
                        )
                    )

                # Deleted History Carving on acquired History / places.sqlite copies
                if (
                    do_recover
                    and artefact["artefact_type"] == "history"
                    and manifest_entry.get("verified")
                    and src not in carved_sources
                ):
                    carved_sources.add(src)
                    deleted_recovery_records.extend(
                        _run_deleted_recovery_for_history(
                            case_id=case_id,
                            browser_name=b_name,
                            profile_name=p_name,
                            manifest_entry=manifest_entry,
                            errors=parse_errors,
                        )
                    )

            # Residual sibling DB recovery (Favicons, Top Sites, Network Action Predictor)
            if do_recover:
                deleted_recovery_records.extend(
                    _run_residual_db_recovery(
                        case_id=case_id,
                        browser_name=b_name,
                        profile_name=p_name,
                        profile_path=p_path,
                        workspace_root=workspace_root,
                        errors=parse_errors,
                    )
                )

    # OS-level recovery collectors (run once per scan)
    if do_recover:
        deleted_recovery_records.extend(collect_windows_dns_cache(case_id))
        deleted_recovery_records.extend(collect_zone_identifier_ads(case_id))

    system_profile["runtime_context"]["collection_end_utc"] = (
        datetime.datetime.now(datetime.timezone.utc).isoformat()
    )

    return {
        "case_id": case_id,
        "system_profile": system_profile,
        "browsers_detected": len(browser_inventory),
        "browser_inventory": browser_inventory,
        "artefact_inventories": artefact_inventories,
        "encryption_status": encryption_reports,
        "acquisition_manifest": acquisition_manifest,
        "parsed_records_count": len(parsed_records),
        "parsed_records": parsed_records,
        "deleted_recovery_count": len(deleted_recovery_records),
        "deleted_recovery_records": deleted_recovery_records,
        "parse_errors": parse_errors,
    }


def run_analysis(report: Dict[str, Any]) -> Dict[str, Any]:
    """Execute Phase 5 analysis across parsed records and acquisition manifest."""
    records = report.get("parsed_records", [])
    return {
        "timeline": build_activity_timeline(records),
        "searches": extract_search_queries(records),
        "gmail_activity": identify_gmail_related_urls(records),
        "site_summary": summarize_site_activity(records),
        "anomalies": detect_anomalies(report),
        "hash_summary": generate_hash_summary(report.get("acquisition_manifest", [])),
    }


def print_summary(
    report: Dict[str, Any],
    do_acquire: bool,
    do_parse: bool,
    do_recover: bool = False,
    analysis_bundle: Optional[Dict[str, Any]] = None,
) -> None:
    os_info = report["system_profile"]["os_info"]
    machine = report["system_profile"]["machine_info"]
    ctx = report["system_profile"]["runtime_context"]

    print("=" * 72)
    print("BROWSER FORENSICS TOOL - FULL PIPELINE (PHASES 1-5 + RECOVERY)")
    print("=" * 72)
    print(f"Case ID          : {report['case_id']}")
    print(f"OS / Build       : {os_info['os_edition']} (Build {os_info['windows_build']}, {os_info['architecture_bits']})")
    print(f"Hostname / Arch  : {machine['hostname']} / {machine['machine_architecture']}")
    print(f"Current User     : {ctx['current_user']} ({ctx['user_profile_dir']})")
    print(f"Collection (UTC) : {ctx['collection_start_utc']} -> {ctx['collection_end_utc']}")
    print("-" * 72)
    print(f"DETECTED BROWSER INSTALLS: {report['browsers_detected']}")
    print(f"UNIQUE PROFILES EXAMINED : {len(report['artefact_inventories'])}")
    print("-" * 72)

    for b in report["browser_inventory"]:
        print(f"\n[{b['browser_name']}] v{b['detected_version']} ({b['install_scope']})")
        print(f"  Executable : {b['executable_path']}")
        print(f"  Profiles   : {b['profiles_count']}")
        for p in b["profiles"]:
            print(f"    - {p['profile_name']}: {p['profile_path']} [{p['access_status']}]")

    print("\n" + "-" * 72)
    print("ARTEFACT INVENTORY SUMMARY")
    print("-" * 72)
    for inv in report["artefact_inventories"]:
        print(f"  {inv['browser_name']} | {inv['profile_name']}: {inv['total_present']}/{inv['total_expected']} present")
        for a in inv["artefacts"]:
            if a["exists"]:
                comp_count = len(a["sqlite_companions"])
                comp_note = f" (+{comp_count} SQLite companion(s))" if comp_count else ""
                print(f"      * {a['artefact_type']:<12} -> {a['relative_path']} [{a['access_status']}]{comp_note}")

    if do_acquire:
        manifest = report["acquisition_manifest"]
        acquired = sum(1 for m in manifest if m.get("acquisition_status") == "acquired")
        verified = sum(1 for m in manifest if m.get("verified"))
        print("\n" + "-" * 72)
        print(f"ACQUISITION      : {acquired}/{len(manifest)} unique files acquired ({verified} SHA-256 verified)")

    if do_parse:
        print(f"PARSED RECORDS   : {report['parsed_records_count']} normalized records")

    if do_recover:
        print(f"DELETED RECOVERY : {report.get('deleted_recovery_count', 0)} carved/residual/OS-log records")

    errors = report.get("parse_errors", [])
    if errors:
        print(f"PARSE ERRORS     : {len(errors)} (see parse_errors in the report JSON)")

    if analysis_bundle:
        hs = analysis_bundle.get("hash_summary", {})
        print("-" * 72)
        print("ANALYSIS SUMMARY")
        print(f"  Timeline Events : {len(analysis_bundle.get('timeline', []))}")
        print(f"  Search Queries  : {len(analysis_bundle.get('searches', []))}")
        print(f"  Gmail Records   : {len(analysis_bundle.get('gmail_activity', []))}")
        print(f"  Anomalies/Notes : {len(analysis_bundle.get('anomalies', []))}")
        print(f"  Hash Re-check   : {hs.get('verified_count', 0)}/{hs.get('total_checked', 0)} verified")

    print("=" * 72)


def main() -> None:
    parser = argparse.ArgumentParser(description="Browser Forensics Tool (Phases 1-5, Recovery & GUI)")
    parser.add_argument("--gui", action="store_true", help="Launch the desktop GUI wizard")
    parser.add_argument("--case-id", default="CASE-001", help="Case identifier for workspace and records")
    parser.add_argument("--acquire", action="store_true", help="Copy authorized artefacts to case_workspace/ with SHA-256 verification")
    parser.add_argument("--parse", action="store_true", help="Parse acquired copies into the shared data contract (implies --acquire)")
    parser.add_argument("--recover", action="store_true", help="Run deleted history carving, residual DB parsing, DNS cache & NTFS Zone.Identifier collectors")
    parser.add_argument("--analyze", action="store_true", help="Run Phase 5 analysis and export CSV/HTML/JSON reports (implies --parse and --recover)")
    parser.add_argument("--no-redact", action="store_true", help="Disable default privacy redaction on exported analysis reports")
    parser.add_argument("--workspace", default="case_workspace", help="Root folder for acquired evidence copies")
    parser.add_argument("--output-dir", default="output", help="Directory for JSON/CSV/HTML reports")
    args = parser.parse_args()

    if args.gui:
        from ui import launch_dashboard
        launch_dashboard()
        return

    do_parse = args.parse or args.analyze
    do_recover = args.recover or args.analyze
    do_acquire = args.acquire or do_parse or do_recover

    report = run_pipeline(
        case_id=args.case_id,
        do_acquire=do_acquire,
        do_parse=do_parse,
        do_recover=do_recover,
        workspace_root=args.workspace,
    )

    out_dir = Path(args.output_dir) / args.case_id
    out_dir.mkdir(parents=True, exist_ok=True)

    analysis_bundle = None
    if args.analyze:
        analysis_bundle = run_analysis(report)

    print_summary(
        report,
        do_acquire=do_acquire,
        do_parse=do_parse,
        do_recover=do_recover,
        analysis_bundle=analysis_bundle,
    )

    # Save full report JSON (unredacted evidence bundle: keep output/ private)
    report_path = out_dir / f"{args.case_id}_forensic_report.json"
    report_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"Saved report to  : {report_path.resolve()}")

    if analysis_bundle is not None:
        export_report = dict(report)
        if not args.no_redact:
            export_report["parsed_records"] = [
                redact_record(r) for r in report.get("parsed_records", [])
            ]

        csv_path = export_timeline_csv(
            analysis_bundle["timeline"],
            str(out_dir / f"{args.case_id}_timeline.csv"),
        )
        html_path = export_html_summary(
            export_report,
            analysis_bundle,
            str(out_dir / f"{args.case_id}_report.html"),
        )
        analysis_json_path = export_analysis_json(
            {"report": export_report, "analysis": analysis_bundle},
            str(out_dir / f"{args.case_id}_analysis.json"),
        )
        print(f"Saved timeline   : {csv_path}")
        print(f"Saved HTML report: {html_path}")
        print(f"Saved analysis   : {analysis_json_path}")


if __name__ == "__main__":
    main()