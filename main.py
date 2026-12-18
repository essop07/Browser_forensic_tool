import argparse
import datetime
import json
from pathlib import Path
from typing import Any, Dict, List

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


def _parse_acquired_artefact(
    browser_name: str,
    browser_version: str,
    profile_name: str,
    profile_path: str,
    case_id: str,
    artefact: Dict[str, Any],
    manifest_entry: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Dispatch an acquired copy to the matching Chromium or Firefox parser."""
    dest_path = manifest_entry.get("destination_path")
    sha256 = manifest_entry.get("acquired_sha256")
    if not dest_path or not sha256 or not manifest_entry.get("verified"):
        return []

    a_type = artefact["artefact_type"]
    is_firefox = "firefox" in browser_name.lower()
    records: List[Dict[str, Any]] = []

    try:
        if is_firefox:
            if a_type == "history":
                records.extend(
                    parse_firefox_history(
                        dest_path, case_id, browser_name, browser_version,
                        profile_name, profile_path, sha256
                    )
                )
            elif a_type == "downloads":
                records.extend(
                    parse_firefox_downloads(
                        dest_path, case_id, browser_name, browser_version,
                        profile_name, profile_path, sha256
                    )
                )
            elif a_type == "bookmarks":
                records.extend(
                    parse_firefox_bookmarks(
                        dest_path, case_id, browser_name, browser_version,
                        profile_name, profile_path, sha256
                    )
                )
            elif a_type == "cookies":
                records.extend(
                    parse_firefox_cookies_metadata(
                        dest_path, case_id, browser_name, browser_version,
                        profile_name, profile_path, sha256
                    )
                )
        else:
            if a_type == "history":
                records.extend(
                    parse_chromium_history(
                        dest_path, case_id, browser_name, browser_version,
                        profile_name, profile_path, sha256
                    )
                )
            elif a_type == "downloads":
                records.extend(
                    parse_chromium_downloads(
                        dest_path, case_id, browser_name, browser_version,
                        profile_name, profile_path, sha256
                    )
                )
            elif a_type == "bookmarks":
                records.extend(
                    parse_chromium_bookmarks(
                        dest_path, case_id, browser_name, browser_version,
                        profile_name, profile_path, sha256
                    )
                )
            elif a_type == "cookies":
                records.extend(
                    parse_chromium_cookies_metadata(
                        dest_path, case_id, browser_name, browser_version,
                        profile_name, profile_path, sha256
                    )
                )
            elif a_type == "login_data":
                records.extend(
                    parse_chromium_login_metadata(
                        dest_path, case_id, browser_name, browser_version,
                        profile_name, profile_path, sha256
                    )
                )
    except Exception:
        return []

    return records


def run_pipeline(
    case_id: str,
    do_acquire: bool = False,
    do_parse: bool = False,
    workspace_root: str = "case_workspace",
) -> Dict[str, Any]:
    """Execute Phase 1 (Discovery), Phase 2 (Inventory), and optionally Phases 3-4."""
    if do_parse:
        do_acquire = True  # Always parse from verified acquired copies, never live sources

    system_profile = collect_system_profile()
    browsers = detect_installed_browsers()

    browser_inventory: List[Dict[str, Any]] = []
    artefact_inventories: List[Dict[str, Any]] = []
    encryption_reports: List[Dict[str, Any]] = []
    acquisition_manifest: List[Dict[str, Any]] = []
    parsed_records: List[Dict[str, Any]] = []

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

            # Phase 2: Artefact Inventory & Encryption Status
            inv = inventory_profile(b_name, p_name, p_path)
            artefact_inventories.append(inv)
            encryption_reports.append(inspect_encryption_status(b_name, p_path))

            # Phase 3: Safe Forensic Copy & SHA-256 Verification
            if do_acquire:
                for artefact in inv["artefacts"]:
                    if not artefact["exists"] or artefact["is_directory"]:
                        continue

                    manifest_entry = acquire_case_copy(
                        case_id=case_id,
                        browser_name=b_name,
                        profile_name=p_name,
                        source_path=artefact["source_path"],
                        workspace_root=workspace_root,
                        companions=artefact.get("sqlite_companions", []),
                    )
                    acquisition_manifest.append(manifest_entry)

                    # Phase 4: Parse from verified acquired copy
                    if do_parse and manifest_entry.get("verified"):
                        parsed_records.extend(
                            _parse_acquired_artefact(
                                browser_name=b_name,
                                browser_version=b_ver,
                                profile_name=p_name,
                                profile_path=p_path,
                                case_id=case_id,
                                artefact=artefact,
                                manifest_entry=manifest_entry,
                            )
                        )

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


def print_summary(report: Dict[str, Any], do_acquire: bool, do_parse: bool, analysis_bundle: Dict[str, Any] | None = None) -> None:
    os_info = report["system_profile"]["os_info"]
    machine = report["system_profile"]["machine_info"]
    ctx = report["system_profile"]["runtime_context"]

    print("=" * 72)
    print("BROWSER FORENSICS TOOL - FULL PIPELINE (PHASES 1-5)")
    print("=" * 72)
    print(f"Case ID          : {report['case_id']}")
    print(f"OS / Build       : {os_info['os_edition']} (Build {os_info['windows_build']}, {os_info['architecture_bits']})")
    print(f"Hostname / Arch  : {machine['hostname']} / {machine['machine_architecture']}")
    print(f"Current User     : {ctx['current_user']} ({ctx['user_profile_dir']})")
    print(f"Collection (UTC) : {ctx['collection_start_utc']} -> {ctx['collection_end_utc']}")
    print("-" * 72)
    print(f"DETECTED BROWSERS: {report['browsers_detected']}")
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
        acquired = sum(1 for m in report["acquisition_manifest"] if m["acquisition_status"] == "acquired")
        verified = sum(1 for m in report["acquisition_manifest"] if m["verified"])
        print("\n" + "-" * 72)
        print(f"ACQUISITION      : {acquired}/{len(report['acquisition_manifest'])} acquired ({verified} SHA-256 verified)")

    if do_parse:
        print(f"PARSED RECORDS   : {report['parsed_records_count']} normalized records")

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
    parser = argparse.ArgumentParser(description="Browser Forensics Tool (Phases 1-5 & GUI)")
    parser.add_argument("--gui", action="store_true", help="Launch the 6-step desktop GUI wizard")
    parser.add_argument("--case-id", default="CASE-001", help="Case identifier for workspace and records")
    parser.add_argument("--acquire", action="store_true", help="Copy authorized artefacts to case_workspace/ with SHA-256 verification")
    parser.add_argument("--parse", action="store_true", help="Parse acquired copies into the shared data contract (implies --acquire)")
    parser.add_argument("--analyze", action="store_true", help="Run Phase 5 analysis and export CSV/HTML/JSON reports (implies --parse)")
    parser.add_argument("--no-redact", action="store_true", help="Disable default privacy redaction on exported analysis reports")
    parser.add_argument("--workspace", default="case_workspace", help="Root folder for acquired evidence copies")
    parser.add_argument("--output-dir", default="output", help="Directory for JSON/CSV/HTML reports")
    args = parser.parse_args()

    if args.gui:
        from ui import launch_dashboard
        launch_dashboard()
        return

    do_parse = args.parse or args.analyze
    do_acquire = args.acquire or do_parse

    report = run_pipeline(
        case_id=args.case_id,
        do_acquire=do_acquire,
        do_parse=do_parse,
        workspace_root=args.workspace,
    )

    out_dir = Path(args.output_dir) / args.case_id
    out_dir.mkdir(parents=True, exist_ok=True)

    analysis_bundle = None
    if args.analyze:
        analysis_bundle = run_analysis(report)

    print_summary(report, do_acquire=do_acquire, do_parse=do_parse, analysis_bundle=analysis_bundle)

    # Save full report JSON
    report_path = out_dir / f"{args.case_id}_forensic_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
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
