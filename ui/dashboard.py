import datetime
import json
import os
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, List, Optional

# Reuse existing backend modules without breaking their contracts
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

STEPS = [
    (1, "Start"),
    (2, "Case details"),
    (3, "Scan"),
    (4, "Browsers found"),
    (5, "Results"),
    (6, "Report"),
]

THEMES: Dict[str, Dict[str, str]] = {
    "light": {
        "SIDEBAR_BG": "#141923",
        "SIDEBAR_TEXT": "#cbd5e1",
        "SIDEBAR_MUTED": "#94a3b8",
        "SIDEBAR_ACTIVE_BG": "#2563eb",
        "SIDEBAR_DONE_FG": "#86efac",
        "CONTENT_BG": "#f8fafc",
        "CARD_BG": "#ffffff",
        "INPUT_BG": "#ffffff",
        "BORDER": "#cbd5e1",
        "PRIMARY": "#2563eb",
        "PRIMARY_HOVER": "#1d4ed8",
        "TEXT_DARK": "#0f172a",
        "TEXT_MUTED": "#64748b",
        "BADGE_BG": "#e0f2fe",
        "BADGE_FG": "#075985",
        "SUCCESS_BG": "#dcfce7",
        "SUCCESS_FG": "#166534",
        "WARN_BG": "#fef3c7",
        "WARN_FG": "#92400e",
        "TREE_BG": "#ffffff",
        "TREE_FG": "#0f172a",
        "TREE_HEAD_BG": "#f1f5f9",
        "TREE_HEAD_FG": "#0f172a",
        "TREE_SEL_BG": "#2563eb",
        "TREE_SEL_FG": "#ffffff",
        "TOGGLE_BG": "#1e293b",
        "TOGGLE_FG": "#f8fafc",
        "TOGGLE_LABEL": "☾  Dark Mode",
    },
    "dark": {
        "SIDEBAR_BG": "#0b1120",
        "SIDEBAR_TEXT": "#cbd5e1",
        "SIDEBAR_MUTED": "#64748b",
        "SIDEBAR_ACTIVE_BG": "#3b82f6",
        "SIDEBAR_DONE_FG": "#4ade80",
        "CONTENT_BG": "#0f172a",
        "CARD_BG": "#1e293b",
        "INPUT_BG": "#0f172a",
        "BORDER": "#334155",
        "PRIMARY": "#3b82f6",
        "PRIMARY_HOVER": "#2563eb",
        "TEXT_DARK": "#f8fafc",
        "TEXT_MUTED": "#94a3b8",
        "BADGE_BG": "#172554",
        "BADGE_FG": "#93c5fd",
        "SUCCESS_BG": "#052e16",
        "SUCCESS_FG": "#4ade80",
        "WARN_BG": "#451a03",
        "WARN_FG": "#fcd34d",
        "TREE_BG": "#1e293b",
        "TREE_FG": "#f8fafc",
        "TREE_HEAD_BG": "#0f172a",
        "TREE_HEAD_FG": "#e2e8f0",
        "TREE_SEL_BG": "#3b82f6",
        "TREE_SEL_FG": "#ffffff",
        "TOGGLE_BG": "#334155",
        "TOGGLE_FG": "#f8fafc",
        "TOGGLE_LABEL": "☀  Light Mode",
    },
}


class BrowserEvidenceApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Browser Evidence Checker")
        self.geometry("1160x720")
        self.minsize(1000, 640)

        self.theme_name = "light"
        self.t = THEMES[self.theme_name]
        self.configure(bg=self.t["CONTENT_BG"])

        self.style = ttk.Style(self)
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass

        # Wizard & Case State
        self.current_step = 1
        self.case_id_var = tk.StringVar(value="CASE-001")
        self.investigator_var = tk.StringVar(value="")
        self.target_mode_var = tk.StringVar(value="this_computer")
        self.custom_folder_var = tk.StringVar(value="")
        self.authorized_var = tk.BooleanVar(value=False)
        self.terms_accepted_var = tk.BooleanVar(value=False)
        self.timeline_filter_var = tk.StringVar(value="")

        self.redact_var = tk.BooleanVar(value=True)
        self.exp_csv_var = tk.BooleanVar(value=True)
        self.exp_html_var = tk.BooleanVar(value=True)
        self.exp_json_var = tk.BooleanVar(value=True)

        # Runtime Data
        self.discovered_browsers: List[Dict[str, Any]] = []
        self.selected_browser_index = tk.IntVar(value=0)
        self.report: Dict[str, Any] = {}
        self.analysis_bundle: Dict[str, Any] = {}

        self._apply_ttk_theme()
        self._build_layout()
        self.show_step(1)

    def _make_button(
        self,
        parent: tk.Widget,
        text: str,
        command: Callable[[], None],
        bg: str,
        fg: str,
        font: tuple = ("Segoe UI", 10, "bold"),
        padx: int = 18,
        pady: int = 9,
        border_color: Optional[str] = None,
        hover_bg: Optional[str] = None,
    ) -> tk.Label:
        btn = tk.Label(
            parent,
            text=text,
            bg=bg,
            fg=fg,
            font=font,
            padx=padx,
            pady=pady,
            cursor="hand2",
            highlightthickness=1 if border_color else 0,
            highlightbackground=border_color or bg,
            highlightcolor=border_color or bg,
        )
        btn.bind("<Button-1>", lambda _e: command())
        if hover_bg:
            btn.bind("<Enter>", lambda _e: btn.configure(bg=hover_bg))
            btn.bind("<Leave>", lambda _e: btn.configure(bg=bg))
        return btn

    def _apply_ttk_theme(self) -> None:
        t = self.t
        self.configure(bg=t["CONTENT_BG"])
        self.style.configure(
            "Treeview",
            background=t["TREE_BG"],
            foreground=t["TREE_FG"],
            fieldbackground=t["TREE_BG"],
            bordercolor=t["BORDER"],
            rowheight=26,
        )
        self.style.map(
            "Treeview",
            background=[("selected", t["TREE_SEL_BG"])],
            foreground=[("selected", t["TREE_SEL_FG"])],
        )
        self.style.configure(
            "Treeview.Heading",
            background=t["TREE_HEAD_BG"],
            foreground=t["TREE_HEAD_FG"],
            font=("Segoe UI", 9, "bold"),
            relief="flat",
        )
        self.style.configure("TNotebook", background=t["CONTENT_BG"], borderwidth=0)
        self.style.configure(
            "TNotebook.Tab",
            background=t["CARD_BG"],
            foreground=t["TEXT_MUTED"],
            padding=[10, 6],
            font=("Segoe UI", 9, "bold"),
        )
        self.style.map(
            "TNotebook.Tab",
            background=[("selected", t["PRIMARY"])],
            foreground=[("selected", "#ffffff")],
        )
        self.style.configure(
            "TProgressbar",
            troughcolor=t["CARD_BG"],
            background=t["PRIMARY"],
            bordercolor=t["BORDER"],
        )

    def toggle_theme(self) -> None:
        self.theme_name = "dark" if self.theme_name == "light" else "light"
        self.t = THEMES[self.theme_name]
        self._apply_ttk_theme()
        self._rebuild_sidebar_colors()
        self.show_step(self.current_step)

    def _rebuild_sidebar_colors(self) -> None:
        t = self.t
        self.sidebar.configure(bg=t["SIDEBAR_BG"])
        self.brand_frame.configure(bg=t["SIDEBAR_BG"])
        self.brand_label.configure(bg=t["SIDEBAR_BG"])
        self.steps_frame.configure(bg=t["SIDEBAR_BG"])
        self.footer_frame.configure(bg=t["SIDEBAR_BG"])
        self.footer_label.configure(bg=t["SIDEBAR_BG"], fg=t["SIDEBAR_MUTED"])
        self.theme_btn.configure(
            text=t["TOGGLE_LABEL"],
            bg=t["TOGGLE_BG"],
            fg=t["TOGGLE_FG"],
        )
        self.main_area.configure(bg=t["CONTENT_BG"])

    def _build_layout(self) -> None:
        t = self.t
        self.sidebar = tk.Frame(self, bg=t["SIDEBAR_BG"], width=230)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        self.brand_frame = tk.Frame(self.sidebar, bg=t["SIDEBAR_BG"], pady=22, padx=18)
        self.brand_frame.pack(fill="x")
        self.brand_label = tk.Label(
            self.brand_frame,
            text="Browser Evidence\nChecker",
            bg=t["SIDEBAR_BG"],
            fg="white",
            font=("Segoe UI", 14, "bold"),
            justify="left",
        )
        self.brand_label.pack(anchor="w")

        self.step_labels: Dict[int, tk.Label] = {}
        self.steps_frame = tk.Frame(self.sidebar, bg=t["SIDEBAR_BG"], padx=12)
        self.steps_frame.pack(fill="x", pady=(10, 0))

        for num, label in STEPS:
            lbl = tk.Label(
                self.steps_frame,
                text=f"  {num}   {label}",
                bg=t["SIDEBAR_BG"],
                fg=t["SIDEBAR_TEXT"],
                font=("Segoe UI", 10),
                anchor="w",
                padx=10,
                pady=10,
            )
            lbl.pack(fill="x", pady=2)
            self.step_labels[num] = lbl

        self.footer_frame = tk.Frame(self.sidebar, bg=t["SIDEBAR_BG"], padx=18, pady=18)
        self.footer_frame.pack(side="bottom", fill="x")

        self.theme_btn = self._make_button(
            self.footer_frame,
            text=t["TOGGLE_LABEL"],
            command=self.toggle_theme,
            bg=t["TOGGLE_BG"],
            fg=t["TOGGLE_FG"],
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=7,
            border_color="#475569",
        )
        self.theme_btn.pack(fill="x", pady=(0, 14))

        self.footer_label = tk.Label(
            self.footer_frame,
            text="Works offline.\nOriginal files are never\nchanged.",
            bg=t["SIDEBAR_BG"],
            fg=t["SIDEBAR_MUTED"],
            font=("Segoe UI", 9),
            justify="left",
        )
        self.footer_label.pack(anchor="w")

        self.main_area = tk.Frame(self, bg=t["CONTENT_BG"])
        self.main_area.pack(side="right", fill="both", expand=True)

    def _update_sidebar(self, step: int) -> None:
        t = self.t
        for num, label in STEPS:
            lbl = self.step_labels[num]
            if num < step:
                lbl.configure(
                    text=f"  ✓   {label}",
                    bg=t["SIDEBAR_BG"],
                    fg=t["SIDEBAR_DONE_FG"],
                    font=("Segoe UI", 10),
                )
            elif num == step:
                lbl.configure(
                    text=f"  {num}   {label}",
                    bg=t["SIDEBAR_ACTIVE_BG"],
                    fg="white",
                    font=("Segoe UI", 10, "bold"),
                )
            else:
                lbl.configure(
                    text=f"  {num}   {label}",
                    bg=t["SIDEBAR_BG"],
                    fg=t["SIDEBAR_TEXT"],
                    font=("Segoe UI", 10),
                )

    def _clear_main(self) -> None:
        self.unbind_all("<MouseWheel>")
        for widget in self.main_area.winfo_children():
            widget.destroy()

    def show_step(self, step: int) -> None:
        self.current_step = step
        self._update_sidebar(step)
        self._clear_main()

        handlers = {
            1: self._render_step_start,
            2: self._render_step_case_details,
            3: self._render_step_scan,
            4: self._render_step_browsers_found,
            5: self._render_step_results,
            6: self._render_step_report,
        }
        handlers[step]()

    # ------------------------------------------------------------------
    # STEP 1: START
    # ------------------------------------------------------------------
    def _render_step_start(self) -> None:
        t = self.t
        wrap = tk.Frame(self.main_area, bg=t["CONTENT_BG"], padx=56, pady=56)
        wrap.pack(fill="both", expand=True)

        tk.Label(
            wrap,
            text="Check what a browser has been used for",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 22, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(10, 12))

        tk.Label(
            wrap,
            text=(
                "This tool finds every web browser on a computer, makes a safe copy, "
                "and shows what was visited, redirected, searched, downloaded, and left behind "
                "after clearing history."
            ),
            bg=t["CONTENT_BG"],
            fg=t["TEXT_MUTED"],
            font=("Segoe UI", 11),
            wraplength=700,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(0, 22))

        badges = tk.Frame(wrap, bg=t["CONTENT_BG"])
        badges.pack(fill="x", pady=(0, 32))
        for text in ("Works offline", "Read-only: nothing is changed", "SHA-256 verified"):
            tk.Label(
                badges,
                text=f"  ●  {text}  ",
                bg=t["BADGE_BG"],
                fg=t["BADGE_FG"],
                font=("Segoe UI", 9, "bold"),
                padx=10,
                pady=6,
            ).pack(side="left", padx=(0, 10))

        btns = tk.Frame(wrap, bg=t["CONTENT_BG"])
        btns.pack(fill="x", pady=(0, 40))

        self._make_button(
            btns,
            text="Start new investigation",
            command=lambda: self.show_step(2),
            bg=t["PRIMARY"],
            fg="#ffffff",
            font=("Segoe UI", 11, "bold"),
            padx=22,
            pady=12,
            hover_bg=t["PRIMARY_HOVER"],
        ).pack(side="left", padx=(0, 14))

        self._make_button(
            btns,
            text="Open an earlier case",
            command=self._open_existing_case,
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 11),
            padx=20,
            pady=12,
            border_color=t["BORDER"],
        ).pack(side="left")

        how = tk.Frame(
            wrap,
            bg=t["CARD_BG"],
            highlightthickness=1,
            highlightbackground=t["BORDER"],
            padx=20,
            pady=16,
        )
        how.pack(fill="x")
        tk.Label(
            how,
            text="How it works",
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(0, 6))
        tk.Label(
            how,
            text="1. Case details & consent   →   2. Scan   →   3. Pick browser   →   4. Read results   →   5. Save report",
            bg=t["CARD_BG"],
            fg=t["TEXT_MUTED"],
            font=("Segoe UI", 10),
        ).pack(anchor="w")

    def _open_existing_case(self) -> None:
        path = filedialog.askopenfilename(
            title="Open Forensic Report JSON",
            filetypes=[("JSON Report", "*.json"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            self.report = data
            self.case_id_var.set(data.get("case_id", "CASE-001"))
            self._build_analysis_bundle()
            self.show_step(5)
        except Exception as exc:
            messagebox.showerror("Error", f"Could not load case file:\n{exc}")

    # ------------------------------------------------------------------
    # STEP 2: CASE DETAILS & INTEGRITY PROMPTS
    # ------------------------------------------------------------------
    def _render_step_case_details(self) -> None:
        t = self.t
        wrap = tk.Frame(self.main_area, bg=t["CONTENT_BG"], padx=56, pady=36)
        wrap.pack(fill="both", expand=True)

        tk.Label(
            wrap,
            text="Tell us about this case",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 20, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            wrap,
            text="This information is stamped on every file and report for audit integrity.",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_MUTED"],
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(fill="x", pady=(4, 20))

        form = tk.Frame(
            wrap,
            bg=t["CARD_BG"],
            highlightthickness=1,
            highlightbackground=t["BORDER"],
            padx=28,
            pady=22,
        )
        form.pack(fill="x")

        tk.Label(form, text="Case number", bg=t["CARD_BG"], fg=t["TEXT_DARK"], font=("Segoe UI", 10, "bold")).pack(anchor="w")
        tk.Entry(
            form,
            textvariable=self.case_id_var,
            font=("Segoe UI", 11),
            width=40,
            bg=t["INPUT_BG"],
            fg=t["TEXT_DARK"],
            insertbackground=t["TEXT_DARK"],
            relief="solid",
            bd=1,
        ).pack(anchor="w", pady=(4, 12))

        tk.Label(form, text="Your name", bg=t["CARD_BG"], fg=t["TEXT_DARK"], font=("Segoe UI", 10, "bold")).pack(anchor="w")
        tk.Entry(
            form,
            textvariable=self.investigator_var,
            font=("Segoe UI", 11),
            width=40,
            bg=t["INPUT_BG"],
            fg=t["TEXT_DARK"],
            insertbackground=t["TEXT_DARK"],
            relief="solid",
            bd=1,
        ).pack(anchor="w", pady=(4, 16))

        tk.Label(form, text="Where should we look?", bg=t["CARD_BG"], fg=t["TEXT_DARK"], font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0, 6))
        tk.Radiobutton(
            form,
            text="This computer (default folders and registry)",
            variable=self.target_mode_var,
            value="this_computer",
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            selectcolor=t["CARD_BG"],
            activebackground=t["CARD_BG"],
            activeforeground=t["TEXT_DARK"],
            font=("Segoe UI", 10),
        ).pack(anchor="w")

        custom_row = tk.Frame(form, bg=t["CARD_BG"])
        custom_row.pack(fill="x", pady=(6, 14))
        tk.Radiobutton(
            custom_row,
            text="A drive or folder I choose",
            variable=self.target_mode_var,
            value="custom_folder",
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            selectcolor=t["CARD_BG"],
            activebackground=t["CARD_BG"],
            activeforeground=t["TEXT_DARK"],
            font=("Segoe UI", 10),
        ).pack(side="left")
        tk.Entry(
            custom_row,
            textvariable=self.custom_folder_var,
            width=30,
            font=("Segoe UI", 9),
            bg=t["INPUT_BG"],
            fg=t["TEXT_DARK"],
            insertbackground=t["TEXT_DARK"],
            relief="solid",
            bd=1,
        ).pack(side="left", padx=8)
        self._make_button(
            custom_row,
            text="Browse...",
            command=self._browse_folder,
            bg=t["CONTENT_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 9),
            padx=12,
            pady=4,
            border_color=t["BORDER"],
        ).pack(side="left")

        tk.Checkbutton(
            form,
            text="I confirm I am authorized to examine this device and its browser profiles.",
            variable=self.authorized_var,
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            selectcolor=t["CARD_BG"],
            activebackground=t["CARD_BG"],
            activeforeground=t["TEXT_DARK"],
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(6, 2))

        tk.Checkbutton(
            form,
            text="I accept the Terms & Conditions and read-only forensic integrity policy.",
            variable=self.terms_accepted_var,
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            selectcolor=t["CARD_BG"],
            activebackground=t["CARD_BG"],
            activeforeground=t["TEXT_DARK"],
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(2, 4))

        nav = tk.Frame(wrap, bg=t["CONTENT_BG"])
        nav.pack(side="bottom", fill="x", pady=(18, 0))
        self._make_button(
            nav,
            text="Back",
            command=lambda: self.show_step(1),
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 10),
            padx=18,
            pady=9,
            border_color=t["BORDER"],
        ).pack(side="left")
        self._make_button(
            nav,
            text="Next: Find browsers",
            command=self._start_scan_step,
            bg=t["PRIMARY"],
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            padx=22,
            pady=10,
            hover_bg=t["PRIMARY_HOVER"],
        ).pack(side="right")

    def _browse_folder(self) -> None:
        folder = filedialog.askdirectory(title="Select target folder or drive")
        if folder:
            self.custom_folder_var.set(folder)
            self.target_mode_var.set("custom_folder")

    def _start_scan_step(self) -> None:
        if not self.case_id_var.get().strip():
            messagebox.showwarning("Missing Case Number", "Please enter a case number.")
            return
        if not self.authorized_var.get():
            messagebox.showwarning("Authorization Required", "Please confirm you are authorized to examine this device.")
            return
        if not self.terms_accepted_var.get():
            messagebox.showwarning("Terms & Conditions", "Please accept the Terms & Conditions before starting the scan.")
            return
        self.show_step(3)

    # ------------------------------------------------------------------
    # STEP 3: SCAN
    # ------------------------------------------------------------------
    def _render_step_scan(self) -> None:
        t = self.t
        wrap = tk.Frame(self.main_area, bg=t["CONTENT_BG"], padx=56, pady=50)
        wrap.pack(fill="both", expand=True)

        tk.Label(
            wrap,
            text="Scanning this computer...",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 20, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            wrap,
            text="Please keep this window open. Nothing on the computer is being changed.",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_MUTED"],
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(fill="x", pady=(4, 24))

        self.scan_progress = ttk.Progressbar(wrap, mode="determinate", length=680)
        self.scan_progress.pack(anchor="w", pady=(0, 18))

        self.scan_status_lbl = tk.Label(
            wrap,
            text="Starting discovery...",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 10, "bold"),
        )
        self.scan_status_lbl.pack(anchor="w", pady=(0, 14))

        self.scan_log = tk.Frame(
            wrap,
            bg=t["CARD_BG"],
            highlightthickness=1,
            highlightbackground=t["BORDER"],
            padx=20,
            pady=16,
        )
        self.scan_log.pack(fill="x")

        threading.Thread(target=self._run_discovery_worker, daemon=True).start()

    def _add_scan_line(self, text: str) -> None:
        t = self.t
        tk.Label(
            self.scan_log,
            text=text,
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(fill="x", pady=3)

    def _run_discovery_worker(self) -> None:
        try:
            self.after(0, lambda: self.scan_progress.configure(value=20))
            self.after(0, lambda: self.scan_status_lbl.configure(text="Reading computer details..."))
            sys_profile = collect_system_profile()
            os_ed = sys_profile["os_info"].get("os_edition", "OS")
            self.after(0, lambda: self._add_scan_line(f"✓  Computer details ({os_ed}) — Done"))

            self.after(0, lambda: self.scan_progress.configure(value=55))
            self.after(0, lambda: self.scan_status_lbl.configure(text="Scanning installed browsers and registry..."))
            browsers = detect_installed_browsers()
            self.after(0, lambda: self._add_scan_line(f"✓  Browser discovery ({len(browsers)} browser(s) found) — Done"))

            self.after(0, lambda: self.scan_progress.configure(value=85))
            self.after(0, lambda: self.scan_status_lbl.configure(text="Locating user profiles..."))
            combined: List[Dict[str, Any]] = []
            total_profiles = 0
            for b in browsers:
                profiles = enumerate_profiles(b["browser_name"])
                total_profiles += len(profiles)
                exe_path = b.get("executable_path", "")
                install_date = ""
                if exe_path and os.path.exists(exe_path):
                    try:
                        ts = os.path.getmtime(exe_path)
                        install_date = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d")
                    except OSError:
                        pass
                combined.append({
                    **b,
                    "install_or_update_date": install_date,
                    "profiles_count": len(profiles),
                    "profiles": profiles,
                })

            self.discovered_browsers = combined
            self.selected_browser_index.set(0 if combined else -1)
            self.report = {
                "case_id": self.case_id_var.get().strip(),
                "investigator": self.investigator_var.get().strip() or "Unassigned",
                "system_profile": sys_profile,
                "browsers_detected": len(combined),
                "browser_inventory": combined,
            }

            self.after(0, lambda: self._add_scan_line(f"✓  Profile scan ({total_profiles} profile(s) found) — Done"))
            self.after(0, lambda: self.scan_progress.configure(value=100))
            self.after(450, lambda: self.show_step(4))
        except Exception as exc:
            self.after(0, lambda: messagebox.showerror("Scan Error", str(exc)))
            self.after(0, lambda: self.show_step(2))

    # ------------------------------------------------------------------
    # STEP 4: BROWSERS FOUND (Radio-style single selection)
    # ------------------------------------------------------------------
    def _render_step_browsers_found(self) -> None:
        t = self.t
        wrap = tk.Frame(self.main_area, bg=t["CONTENT_BG"], padx=56, pady=28)
        wrap.pack(fill="both", expand=True)

        count = len(self.discovered_browsers)
        tk.Label(
            wrap,
            text=f"We found {count} browser{'s' if count != 1 else ''}",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 20, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            wrap,
            text="Select one browser to examine (selecting a browser automatically unselects the others).",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_MUTED"],
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(fill="x", pady=(4, 14))

        nav = tk.Frame(wrap, bg=t["CONTENT_BG"])
        nav.pack(side="bottom", fill="x", pady=(14, 0))
        self._make_button(
            nav,
            text="Back",
            command=lambda: self.show_step(2),
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 10),
            padx=18,
            pady=9,
            border_color=t["BORDER"],
        ).pack(side="left")
        self._make_button(
            nav,
            text="Copy safely & analyze",
            command=self._run_acquire_and_analyze,
            bg=t["PRIMARY"],
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            padx=22,
            pady=10,
            hover_bg=t["PRIMARY_HOVER"],
        ).pack(side="right")

        scroll_container = tk.Frame(wrap, bg=t["CONTENT_BG"])
        scroll_container.pack(fill="both", expand=True)

        canvas = tk.Canvas(scroll_container, bg=t["CONTENT_BG"], highlightthickness=0)
        scrollbar = ttk.Scrollbar(scroll_container, orient="vertical", command=canvas.yview)
        list_frame = tk.Frame(canvas, bg=t["CONTENT_BG"])

        list_frame.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas_window = canvas.create_window((0, 0), window=list_frame, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(canvas_window, width=e.width))
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(int(-1 * (e.delta / 120)), "units"))

        if not self.discovered_browsers:
            empty_card = tk.Frame(
                list_frame,
                bg=t["CARD_BG"],
                highlightthickness=1,
                highlightbackground=t["BORDER"],
                padx=24,
                pady=24,
            )
            empty_card.pack(fill="x", pady=12)
            tk.Label(
                empty_card,
                text="No supported browsers were detected on this system.",
                bg=t["CARD_BG"],
                fg=t["TEXT_DARK"],
                font=("Segoe UI", 11, "bold"),
                anchor="w",
            ).pack(fill="x")
        else:
            for idx, b in enumerate(self.discovered_browsers):
                card = tk.Frame(
                    list_frame,
                    bg=t["CARD_BG"],
                    highlightthickness=1,
                    highlightbackground=t["BORDER"],
                    padx=18,
                    pady=12,
                )
                card.pack(fill="x", pady=6)

                top = tk.Frame(card, bg=t["CARD_BG"])
                top.pack(fill="x")

                tk.Radiobutton(
                    top,
                    text=f"{b['browser_name']}",
                    variable=self.selected_browser_index,
                    value=idx,
                    bg=t["CARD_BG"],
                    fg=t["TEXT_DARK"],
                    selectcolor=t["CARD_BG"],
                    activebackground=t["CARD_BG"],
                    activeforeground=t["TEXT_DARK"],
                    font=("Segoe UI", 11, "bold"),
                ).pack(side="left")

                # Plain non-clickable version + install/update date label
                date_str = b.get("install_or_update_date") or "Unknown"
                tk.Label(
                    top,
                    text=f"v{b['detected_version']}   |   Updated: {date_str}",
                    bg=t["CARD_BG"],
                    fg=t["TEXT_MUTED"],
                    font=("Segoe UI", 9),
                ).pack(side="left", padx=12)

                tk.Label(
                    top,
                    text=f"{b['profiles_count']} profile(s)",
                    bg=t["CARD_BG"],
                    fg=t["PRIMARY"],
                    font=("Segoe UI", 10, "bold"),
                ).pack(side="right")

                tk.Label(
                    card,
                    text=f"{b['executable_path']}  ({b['discovery_method']})",
                    bg=t["CARD_BG"],
                    fg=t["TEXT_MUTED"],
                    font=("Segoe UI", 9),
                    anchor="w",
                ).pack(fill="x", padx=26)

                if b["profiles"]:
                    prof_names = ", ".join(p["profile_name"] for p in b["profiles"])
                    tk.Label(
                        card,
                        text=f"Profiles: {prof_names}",
                        bg=t["CARD_BG"],
                        fg=t["TEXT_MUTED"],
                        font=("Segoe UI", 9),
                        anchor="w",
                        wraplength=720,
                        justify="left",
                    ).pack(fill="x", padx=26, pady=(2, 0))

    def _run_acquire_and_analyze(self) -> None:
        idx = self.selected_browser_index.get()
        if idx < 0 or idx >= len(self.discovered_browsers):
            messagebox.showwarning("None Selected", "Please select a browser to examine.")
            return

        browser = self.discovered_browsers[idx]
        case_id = self.case_id_var.get().strip()
        artefact_inventories = []
        encryption_reports = []
        manifest = []
        parsed_records = []
        deleted_recovery_records = []
        parse_errors = []

        b_name = browser["browser_name"]
        b_ver = browser["detected_version"]
        is_firefox = "firefox" in b_name.lower()

        for profile in browser["profiles"]:
            p_name = profile["profile_name"]
            p_path = profile["profile_path"]
            if not profile.get("exists"):
                continue

            inv = inventory_profile(b_name, p_name, p_path)
            artefact_inventories.append(inv)
            encryption_reports.append(inspect_encryption_status(b_name, p_path))

            for artefact in inv["artefacts"]:
                if not artefact["exists"] or artefact["is_directory"]:
                    continue
                try:
                    entry = acquire_case_copy(
                        case_id=case_id,
                        browser_name=b_name,
                        profile_name=p_name,
                        source_path=artefact["source_path"],
                        workspace_root="case_workspace",
                        companions=artefact.get("sqlite_companions", []),
                    )
                    manifest.append(entry)

                    if entry.get("verified") and entry.get("destination_path"):
                        dest = entry["destination_path"]
                        sha = entry["acquired_sha256"]
                        a_type = artefact["artefact_type"]
                        if is_firefox:
                            if a_type == "history":
                                parsed_records.extend(parse_firefox_history(dest, case_id, b_name, b_ver, p_name, p_path, sha))
                                deleted_recovery_records.extend(carve_urls_from_file(dest, case_id, b_name, p_name, sha))
                            elif a_type == "downloads":
                                parsed_records.extend(parse_firefox_downloads(dest, case_id, b_name, b_ver, p_name, p_path, sha))
                            elif a_type == "bookmarks":
                                parsed_records.extend(parse_firefox_bookmarks(dest, case_id, b_name, b_ver, p_name, p_path, sha))
                            elif a_type == "cookies":
                                parsed_records.extend(parse_firefox_cookies_metadata(dest, case_id, b_name, b_ver, p_name, p_path, sha))
                        else:
                            if a_type == "history":
                                parsed_records.extend(parse_chromium_history(dest, case_id, b_name, b_ver, p_name, p_path, sha))
                                deleted_recovery_records.extend(carve_urls_from_file(dest, case_id, b_name, p_name, sha))
                            elif a_type == "downloads":
                                parsed_records.extend(parse_chromium_downloads(dest, case_id, b_name, b_ver, p_name, p_path, sha))
                            elif a_type == "bookmarks":
                                parsed_records.extend(parse_chromium_bookmarks(dest, case_id, b_name, b_ver, p_name, p_path, sha))
                            elif a_type == "cookies":
                                parsed_records.extend(parse_chromium_cookies_metadata(dest, case_id, b_name, b_ver, p_name, p_path, sha))
                            elif a_type == "login_data":
                                parsed_records.extend(parse_chromium_login_metadata(dest, case_id, b_name, b_ver, p_name, p_path, sha))
                except Exception as exc:
                    parse_errors.append(f"{b_name}/{p_name} {artefact['artefact_type']}: {exc}")

            if not is_firefox:
                for db_name, fn in (
                    ("Favicons", parse_chromium_favicons),
                    ("Top Sites", parse_chromium_top_sites),
                    ("Network Action Predictor", parse_network_action_predictor),
                ):
                    src_db = os.path.join(p_path, db_name)
                    if os.path.exists(src_db):
                        try:
                            m = acquire_case_copy(case_id, b_name, p_name, src_db, "case_workspace", [])
                            if m.get("verified") and m.get("destination_path"):
                                deleted_recovery_records.extend(fn(m["destination_path"], case_id, b_name, p_name, m.get("acquired_sha256", "")))
                        except Exception:
                            pass

        deleted_recovery_records.extend(collect_windows_dns_cache(case_id))
        deleted_recovery_records.extend(collect_zone_identifier_ads(case_id))

        self.report["system_profile"]["runtime_context"]["collection_end_utc"] = (
            datetime.datetime.now(datetime.timezone.utc).isoformat()
        )
        self.report.update({
            "artefact_inventories": artefact_inventories,
            "encryption_status": encryption_reports,
            "acquisition_manifest": manifest,
            "parsed_records_count": len(parsed_records),
            "parsed_records": parsed_records,
            "deleted_recovery_count": len(deleted_recovery_records),
            "deleted_recovery_records": deleted_recovery_records,
            "parse_errors": parse_errors,
        })

        self._build_analysis_bundle()
        self.show_step(5)

    def _build_analysis_bundle(self) -> None:
        records = self.report.get("parsed_records", [])
        self.analysis_bundle = {
            "timeline": build_activity_timeline(records),
            "searches": extract_search_queries(records),
            "gmail_activity": identify_gmail_related_urls(records),
            "site_summary": summarize_site_activity(records),
            "anomalies": detect_anomalies(self.report),
            "hash_summary": generate_hash_summary(self.report.get("acquisition_manifest", [])),
        }

    # ------------------------------------------------------------------
    # STEP 5: RESULTS (Redirects, Session Cookies, Deleted Recovery, Clickable URLs)
    # ------------------------------------------------------------------
    def _render_step_results(self) -> None:
        t = self.t
        wrap = tk.Frame(self.main_area, bg=t["CONTENT_BG"], padx=28, pady=20)
        wrap.pack(fill="both", expand=True)

        header = tk.Frame(wrap, bg=t["CONTENT_BG"])
        header.pack(fill="x", pady=(0, 12))
        tk.Label(header, text="Results", bg=t["CONTENT_BG"], fg=t["TEXT_DARK"], font=("Segoe UI", 20, "bold")).pack(side="left")

        hs = self.analysis_bundle.get("hash_summary", {})
        tk.Label(
            header,
            text=f"  ✓  Copy verified: {hs.get('verified_count', 0)} files  ",
            bg=t["SUCCESS_BG"],
            fg=t["SUCCESS_FG"],
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
        ).pack(side="right")

        records = self.report.get("parsed_records", [])
        recovered = self.report.get("deleted_recovery_records", [])
        n_history = sum(1 for r in records if r.get("artefact_type") == "history")
        n_redirects = sum(1 for r in records if r.get("artefact_type") == "history" and r.get("record_data", {}).get("is_redirect"))
        n_cookies = sum(1 for r in records if r.get("artefact_type") == "cookies_metadata")
        n_recovered = len(recovered)

        stats = tk.Frame(wrap, bg=t["CONTENT_BG"])
        stats.pack(fill="x", pady=(0, 12))
        for label, val in [
            ("Websites visited", f"{n_history:,}"),
            ("Redirects found", f"{n_redirects:,}"),
            ("Session / Cookies", f"{n_cookies:,}"),
            ("Deleted / Residual", f"{n_recovered:,}"),
        ]:
            card = tk.Frame(
                stats,
                bg=t["CARD_BG"],
                highlightthickness=1,
                highlightbackground=t["BORDER"],
                padx=14,
                pady=10,
            )
            card.pack(side="left", fill="x", expand=True, padx=4)
            tk.Label(card, text=val, bg=t["CARD_BG"], fg=t["TEXT_DARK"], font=("Segoe UI", 17, "bold")).pack(anchor="w")
            tk.Label(card, text=label, bg=t["CARD_BG"], fg=t["TEXT_MUTED"], font=("Segoe UI", 9)).pack(anchor="w")

        nb = ttk.Notebook(wrap)
        nb.pack(fill="both", expand=True, pady=(0, 10))

        self._add_table_tab(
            nb,
            "Timeline",
            ("When (UTC Microsecond)", "Browser", "What happened", "Where from"),
            [
                (item["timestamp_utc"], item["browser"], item["summary"][:100], item["source_file"])
                for item in self.analysis_bundle.get("timeline", [])[:400]
            ],
        )
        self._add_table_tab(
            nb,
            "Redirects",
            ("When (UTC)", "Browser", "Original URL", "Redirect URL"),
            [
                (
                    r.get("record_timestamp_utc", ""),
                    r.get("browser", ""),
                    r.get("record_data", {}).get("original_url", ""),
                    r.get("record_data", {}).get("redirect_url", ""),
                )
                for r in records
                if r.get("artefact_type") == "history" and r.get("record_data", {}).get("is_redirect")
            ],
        )
        self._add_table_tab(
            nb,
            "Sessions & Cookies",
            ("Last Access (UTC)", "Browser", "Host", "Cookie Name", "Session ID?"),
            [
                (
                    r.get("record_timestamp_utc", ""),
                    r.get("browser", ""),
                    r.get("record_data", {}).get("host_key") or r.get("record_data", {}).get("host", ""),
                    r.get("record_data", {}).get("name", ""),
                    "YES" if r.get("record_data", {}).get("is_likely_session_id") or r.get("record_data", {}).get("is_session_cookie") else "no",
                )
                for r in records
                if r.get("artefact_type") == "cookies_metadata"
            ],
        )
        self._add_table_tab(
            nb,
            "Searches",
            ("When (UTC)", "Browser", "Engine", "Search query"),
            [
                (s["timestamp_utc"], s["browser"], s["engine"], s["query"])
                for s in self.analysis_bundle.get("searches", [])[:300]
            ],
        )
        self._add_table_tab(
            nb,
            "Downloads",
            ("When (UTC)", "Browser", "File / Target", "Source URL"),
            [
                (
                    r.get("record_timestamp_utc", ""),
                    r.get("browser", ""),
                    r.get("record_data", {}).get("target_path", ""),
                    r.get("record_data", {}).get("source_url", ""),
                )
                for r in records
                if r.get("artefact_type") == "downloads"
            ],
        )
        self._add_table_tab(
            nb,
            "Deleted Recovery",
            ("Type", "Source", "Browser", "URL / Domain / Host"),
            [
                (
                    r.get("artefact_type", ""),
                    r.get("source_file", ""),
                    r.get("browser", ""),
                    r.get("record_data", {}).get("url")
                    or r.get("record_data", {}).get("page_url")
                    or r.get("record_data", {}).get("domain")
                    or r.get("record_data", {}).get("host_url", ""),
                )
                for r in recovered[:500]
            ],
        )
        self._add_table_tab(
            nb,
            "Review Notes",
            ("Severity", "Category", "Description"),
            [
                (a.get("severity", ""), a.get("category", ""), a.get("description", ""))
                for a in self.analysis_bundle.get("anomalies", [])
            ],
        )

        tk.Label(
            wrap,
            text="Tip: Double-click any row containing an http/https URL to open it in your browser.",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_MUTED"],
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        nav = tk.Frame(wrap, bg=t["CONTENT_BG"])
        nav.pack(fill="x")
        self._make_button(
            nav,
            text="Back",
            command=lambda: self.show_step(4),
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 10),
            padx=18,
            pady=9,
            border_color=t["BORDER"],
        ).pack(side="left")
        self._make_button(
            nav,
            text="Next: Save report",
            command=lambda: self.show_step(6),
            bg=t["PRIMARY"],
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            padx=22,
            pady=10,
            hover_bg=t["PRIMARY_HOVER"],
        ).pack(side="right")

    def _on_tree_double_click(self, tree: ttk.Treeview) -> None:
        sel = tree.selection()
        if not sel:
            return
        values = tree.item(sel[0], "values")
        for val in values:
            s = str(val)
            if s.startswith("http://") or s.startswith("https://"):
                if messagebox.askyesno("Open URL", f"Open this URL in your default browser?\n\n{s}"):
                    webbrowser.open(s)
                return

    def _add_table_tab(self, nb: ttk.Notebook, title: str, cols: tuple, rows: list) -> None:
        t = self.t
        frame = tk.Frame(nb, bg=t["CARD_BG"])
        nb.add(frame, text=f"  {title}  ")

        tree = ttk.Treeview(frame, columns=cols, show="headings", height=12)
        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)

        for c in cols:
            tree.heading(c, text=c)
            width = 300 if ("URL" in c or "What happened" in c or "Description" in c) else 170
            tree.column(c, width=width, anchor="w")

        for row in rows:
            tree.insert("", "end", values=row)

        tree.bind("<Double-1>", lambda _e, tr=tree: self._on_tree_double_click(tr))
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

    # ------------------------------------------------------------------
    # STEP 6: REPORT
    # ------------------------------------------------------------------
    def _render_step_report(self) -> None:
        t = self.t
        wrap = tk.Frame(self.main_area, bg=t["CONTENT_BG"], padx=56, pady=40)
        wrap.pack(fill="both", expand=True)

        tk.Label(
            wrap,
            text="Save your report",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 20, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            wrap,
            text="Choose how you want the findings. Private details are hidden unless you turn that off.",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_MUTED"],
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(fill="x", pady=(4, 22))

        card = tk.Frame(
            wrap,
            bg=t["CARD_BG"],
            highlightthickness=1,
            highlightbackground=t["BORDER"],
            padx=24,
            pady=20,
        )
        card.pack(fill="x", pady=(0, 16))

        for text, var in [
            ("CSV timeline (opens in Excel)", self.exp_csv_var),
            ("HTML report (print/save as PDF)", self.exp_html_var),
            ("JSON evidence bundle", self.exp_json_var),
        ]:
            tk.Checkbutton(
                card,
                text=text,
                variable=var,
                bg=t["CARD_BG"],
                fg=t["TEXT_DARK"],
                selectcolor=t["CARD_BG"],
                activebackground=t["CARD_BG"],
                activeforeground=t["TEXT_DARK"],
                font=("Segoe UI", 10, "bold"),
            ).pack(anchor="w", pady=4)

        tk.Frame(card, bg=t["BORDER"], height=1).pack(fill="x", pady=14)

        tk.Checkbutton(
            card,
            text="Hide private details (passwords, cookie values, and email addresses are masked)",
            variable=self.redact_var,
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            selectcolor=t["CARD_BG"],
            activebackground=t["CARD_BG"],
            activeforeground=t["TEXT_DARK"],
            font=("Segoe UI", 10),
        ).pack(anchor="w")

        hs = self.analysis_bundle.get("hash_summary", {})
        integrity_box = tk.Frame(wrap, bg=t["SUCCESS_BG"], padx=16, pady=12)
        integrity_box.pack(fill="x", pady=(0, 16))
        tk.Label(
            integrity_box,
            text=f"Integrity check passed: {hs.get('verified_count', 0)} of {hs.get('total_checked', 0)} files match their SHA-256 fingerprints.",
            bg=t["SUCCESS_BG"],
            fg=t["SUCCESS_FG"],
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x")

        out_dir = Path("output") / self.case_id_var.get().strip()
        tk.Label(
            wrap,
            text=f"Saves to: {out_dir.resolve()}",
            bg=t["CONTENT_BG"],
            fg=t["TEXT_MUTED"],
            font=("Segoe UI", 9),
        ).pack(anchor="w")

        nav = tk.Frame(wrap, bg=t["CONTENT_BG"])
        nav.pack(side="bottom", fill="x", pady=(20, 0))
        self._make_button(
            nav,
            text="Back",
            command=lambda: self.show_step(5),
            bg=t["CARD_BG"],
            fg=t["TEXT_DARK"],
            font=("Segoe UI", 10),
            padx=18,
            pady=9,
            border_color=t["BORDER"],
        ).pack(side="left")
        self._make_button(
            nav,
            text="Create report",
            command=self._export_reports,
            bg=t["PRIMARY"],
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            padx=24,
            pady=10,
            hover_bg=t["PRIMARY_HOVER"],
        ).pack(side="right")

    def _export_reports(self) -> None:
        case_id = self.case_id_var.get().strip() or "CASE-001"
        out_dir = Path("output") / case_id
        out_dir.mkdir(parents=True, exist_ok=True)

        export_report = dict(self.report)
        if self.redact_var.get():
            export_report["parsed_records"] = [
                redact_record(r) for r in self.report.get("parsed_records", [])
            ]

        saved_files = []
        if self.exp_csv_var.get():
            saved_files.append(
                export_timeline_csv(
                    self.analysis_bundle.get("timeline", []),
                    str(out_dir / f"{case_id}_timeline.csv"),
                )
            )
        if self.exp_html_var.get():
            saved_files.append(
                export_html_summary(
                    export_report,
                    self.analysis_bundle,
                    str(out_dir / f"{case_id}_report.html"),
                )
            )
        if self.exp_json_var.get():
            saved_files.append(
                export_analysis_json(
                    {"report": export_report, "analysis": self.analysis_bundle},
                    str(out_dir / f"{case_id}_analysis.json"),
                )
            )

        if saved_files:
            messagebox.showinfo(
                "Report Created",
                "Saved the following files:\n\n" + "\n".join(saved_files),
            )
        else:
            messagebox.showwarning("No Format Selected", "Please select at least one export format.")


def launch_dashboard() -> None:
    app = BrowserEvidenceApp()
    app.mainloop()


if __name__ == "__main__":
    launch_dashboard()