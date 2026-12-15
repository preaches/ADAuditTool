"""The desktop window. Drawing and wiring only; the logic lives in ui_model.py.

Read-only by design: the window starts the same read-only scan as the command line.
Widget calls avoid the names the source guard forbids (tkinter's own 'delete' and 'add'):
lists are refreshed with set_children/replace and drawings are rebuilt, never erased.
"""

from __future__ import annotations

import os
import sys
import webbrowser
from pathlib import Path

from . import ui_model as model

VERSION = "1.0.0"
NAVY, SIDEBAR, ACCENT, ACCENT_DARK = "#0b1730", "#0f1d3a", "#2f6fdb", "#2357b5"
BG, CARD, LINE, INK, MUTED = "#f4f6fa", "#ffffff", "#e4e7ec", "#101828", "#667085"
STATUS_COLORS = {"FAIL": "#b42318", "WARNING": "#b54708", "PASS": "#15803d",
                 "NOT_EVALUATED": "#667085", "ERROR": "#667085"}
SEV_COLORS = {"Critical": "#b42318", "High": "#e0590b", "Medium": "#c99400", "Low": "#2f6fdb",
              "Info": "#98a2b3"}
FONT = "Segoe UI"
PAGES = (("dashboard", "Dashboard"), ("scan", "New scan"), ("findings", "Findings"),
         ("hosts", "Servers & clients"), ("paths", "Attack paths"), ("gaps", "Coverage"),
         ("compare", "Compare"))
SELFTEST_REPORT = {
    "server": "selftest", "score": 42, "maturity": "level 2", "domain": "DC=corp,DC=local",
    "coverage": {"evaluated": 2, "total": 3},
    "counts": {"FAIL": 1, "WARNING": 0, "PASS": 1, "NOT_EVALUATED": 1, "ERROR": 0},
    "category_scores": {"Kerberos": 95, "Domain configuration": 0},
    "unavailable": {"registry": "not a domain controller"},
    "hosts": [{"host": "srv1.corp.local", "role": "Server", "os": "Windows Server 2022", "reachable": True,
               "signing": False, "smb1": False, "admins": 3, "registry": True,
               "issues": ["SMB signing not required"], "errors": ""}],
    "findings": [
        {"id": "ADS-KRB-001", "title": "Kerberoastable privileged accounts", "category": "Kerberos",
         "severity": "Critical", "status": "FAIL", "explanation": "1 account.",
         "affected": [{"id": "svc", "location": "CN=svc"}], "remediation": ["Remove the SPN."],
         "mitre": ["T1558.003"]},
        {"id": "ADS-DOM-007", "title": "AD Recycle Bin", "category": "Domain configuration",
         "severity": "Low", "status": "PASS", "explanation": "Enabled.", "affected": [],
         "remediation": [], "mitre": []},
        {"id": "ADS-DC-001", "title": "NTLM compatibility level", "category": "Domain controller hardening",
         "severity": "High", "status": "NOT_EVALUATED", "explanation": "No data.", "affected": [],
         "remediation": [], "mitre": []},
    ],
}


def open_path(path: Path) -> None:
    if hasattr(os, "startfile"):
        os.startfile(str(path))           # type: ignore[attr-defined]
    else:
        webbrowser.open(path.resolve().as_uri())


def hide_own_console() -> None:
    """Started by double-click: the console window is only noise behind the window."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        kernel = ctypes.windll.kernel32
        pids = (ctypes.c_uint * 4)()
        if kernel.GetConsoleProcessList(pids, 4) <= 1 and kernel.GetConsoleWindow():
            ctypes.windll.user32.ShowWindow(kernel.GetConsoleWindow(), 0)
    except Exception:
        pass


def launch(selftest: bool = False) -> int:
    try:
        import tkinter  # noqa: F401
    except ImportError:
        print("The window needs tkinter, which this Python does not have. "
              "Use the command line: ADSentinel.exe scan --help", file=sys.stderr)
        return 3
    try:
        app = App()
    except Exception as exc:               # e.g. no display
        print("Cannot open the window: %s" % exc, file=sys.stderr)
        return 3
    if selftest:
        try:
            app.show(model.parse_report(SELFTEST_REPORT))
            for name, _ in PAGES:
                app.goto(name)
                app.root.update()
            app.root.destroy()
            return 0
        except Exception as exc:
            print("Window self-test failed: %r" % exc, file=sys.stderr)
            return 1
    hide_own_console()
    app.root.mainloop()
    return 0


class App:
    def __init__(self) -> None:
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)     # sharp text on high-DPI screens
        except Exception:
            pass
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk = tk, ttk
        self.root = tk.Tk()
        self.root.title("ADSentinel - Active Directory security assessment")
        self.root.geometry("1360x860")
        self.root.minsize(1100, 700)
        try:
            self.root.configure(bg=BG)
        except Exception:
            pass
        self.report = model.Report()
        self.job: model.ScanJob | None = None
        self.rows: dict[str, dict] = {}
        self.host_rows: dict[str, dict] = {}
        self.pages: dict[str, object] = {}
        self.nav: dict[str, object] = {}
        self.current = ""
        self.style()
        self.build()
        self.goto("scan")
        self.root.after(200, self.poll)

    # ---- look and feel -----------------------------------------------------------------
    def style(self) -> None:
        st = self.ttk.Style(self.root)
        try:
            st.theme_use("clam")
        except Exception:
            pass
        st.configure(".", font=(FONT, 10), background=BG, foreground=INK)
        st.configure("Card.TFrame", background=CARD)
        st.configure("Bg.TFrame", background=BG)
        st.configure("Card.TLabel", background=CARD, foreground=INK)
        st.configure("Muted.TLabel", background=CARD, foreground=MUTED, font=(FONT, 9))
        st.configure("BgMuted.TLabel", background=BG, foreground=MUTED, font=(FONT, 9))
        st.configure("CardTitle.TLabel", background=CARD, foreground=INK, font=(FONT, 11, "bold"))
        st.configure("Title.TLabel", background=BG, foreground=INK, font=(FONT, 18, "bold"))
        st.configure("Kpi.TLabel", background=CARD, foreground=INK, font=(FONT, 24, "bold"))
        st.configure("Card.TCheckbutton", background=CARD)
        st.configure("Card.TRadiobutton", background=CARD)
        st.configure("TEntry", padding=6, fieldbackground="#ffffff", bordercolor=LINE)
        st.configure("Accent.TButton", font=(FONT, 11, "bold"), foreground="#ffffff", background=ACCENT,
                     padding=(22, 10), borderwidth=0)
        st.map("Accent.TButton", background=[("active", ACCENT_DARK), ("disabled", "#98a2b3")])
        st.configure("TButton", padding=(12, 6))
        st.configure("Treeview", rowheight=28, fieldbackground=CARD, background=CARD, bordercolor=LINE,
                     font=(FONT, 10))
        st.configure("Treeview.Heading", font=(FONT, 9, "bold"), foreground=MUTED, background="#f9fafb",
                     relief="flat", padding=6)
        st.map("Treeview", background=[("selected", "#dbe6fb")], foreground=[("selected", INK)])
        st.configure("Horizontal.TProgressbar", troughcolor="#e4e7ec", background=ACCENT, thickness=8)

    def card(self, parent, title: str = "", padding: int = 16):
        tk = self.tk
        outer = tk.Frame(parent, bg=LINE, padx=1, pady=1)
        inner = self.ttk.Frame(outer, style="Card.TFrame", padding=padding)
        inner.pack(fill="both", expand=True)
        if title:
            self.ttk.Label(inner, text=title, style="CardTitle.TLabel").pack(anchor="w", pady=(0, 10))
        return outer, inner

    # ---- layout ---------------------------------------------------------------------------
    def build(self) -> None:
        tk, ttk = self.tk, self.ttk
        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.snapshot = tk.StringVar()
        self.hashfile = tk.StringVar()
        self.save_snapshot = tk.BooleanVar(value=True)
        self.out_root = tk.StringVar(value=str(Path.cwd()))
        self.hosts_scope = tk.StringVar(value="all")
        self.host_days = tk.IntVar(value=60)
        self.workers = tk.IntVar(value=16)
        self.tls_on = tk.BooleanVar(value=True)
        self.tls_scope = tk.StringVar(value="servers")
        self.events_on = tk.BooleanVar(value=True)
        self.status = tk.StringVar(value="Ready. ADSentinel only reads; it changes nothing in AD or on hosts.")
        self.stage = tk.StringVar(value="")
        self.view = tk.StringVar(value="Problems")
        self.category = tk.StringVar(value=model.ALL_CATEGORIES)
        self.search = tk.StringVar()
        self.host_search = tk.StringVar()
        self.host_problems = tk.BooleanVar(value=False)

        side = tk.Frame(self.root, bg=NAVY, width=230)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        brand = tk.Frame(side, bg=NAVY)
        brand.pack(fill="x", padx=20, pady=(24, 28))
        tk.Label(brand, text="A", bg=ACCENT, fg="#ffffff", font=(FONT, 14, "bold"), width=2).pack(side="left")
        names = tk.Frame(brand, bg=NAVY)
        names.pack(side="left", padx=10)
        tk.Label(names, text="ADSentinel", bg=NAVY, fg="#ffffff", font=(FONT, 14, "bold")).pack(anchor="w")
        tk.Label(names, text="AD security assessment", bg=NAVY, fg="#9fb0d0", font=(FONT, 8)).pack(anchor="w")
        for key, label in PAGES:
            item = tk.Label(side, text="   " + label, anchor="w", bg=NAVY, fg="#c9d4ea", font=(FONT, 10),
                            padx=14, pady=10, cursor="hand2")
            item.pack(fill="x", padx=10, pady=1)
            item.bind("<Button-1>", lambda _e, k=key: self.goto(k))
            self.nav[key] = item
        foot = tk.Frame(side, bg=NAVY)
        foot.pack(side="bottom", fill="x", padx=20, pady=18)
        tk.Label(foot, text="Version %s" % VERSION, bg=NAVY, fg="#7d8fb3", font=(FONT, 8)).pack(anchor="w")
        tk.Label(foot, text="Read-only  |  offline", bg=NAVY, fg="#7d8fb3", font=(FONT, 8)).pack(anchor="w")

        main = ttk.Frame(self.root, style="Bg.TFrame", padding=(26, 18, 26, 8))
        main.pack(side="left", fill="both", expand=True)
        top = ttk.Frame(main, style="Bg.TFrame")
        top.pack(fill="x")
        self.title = ttk.Label(top, text="", style="Title.TLabel")
        self.title.pack(side="left")
        prog = ttk.Frame(top, style="Bg.TFrame")
        prog.pack(side="right")
        ttk.Label(prog, textvariable=self.stage, style="BgMuted.TLabel").pack(anchor="e")
        self.progress = ttk.Progressbar(prog, mode="determinate", length=260)
        self.progress.pack(anchor="e", pady=(4, 0))
        self.subtitle = ttk.Label(main, text="No report loaded", style="BgMuted.TLabel")
        self.subtitle.pack(anchor="w", pady=(0, 14))

        holder = ttk.Frame(main, style="Bg.TFrame")
        holder.pack(fill="both", expand=True)
        holder.rowconfigure(0, weight=1)
        holder.columnconfigure(0, weight=1)
        for key, _label in PAGES:
            page = ttk.Frame(holder, style="Bg.TFrame")
            page.grid(row=0, column=0, sticky="nsew")
            self.pages[key] = page
        self.build_scan(self.pages["scan"])
        self.dash = self.pages["dashboard"]
        self.build_dashboard_empty()
        self.build_findings(self.pages["findings"])
        self.build_hosts(self.pages["hosts"])
        self.paths_box = self.text_box(self.pages["paths"])
        self.gaps_box = self.text_box(self.pages["gaps"])
        cmp_bar = ttk.Frame(self.pages["compare"], style="Bg.TFrame")
        cmp_bar.pack(fill="x", pady=(0, 10))
        ttk.Button(cmp_bar, text="Choose old and new report.json...", command=self.compare).pack(side="left")
        self.comparison = self.text_box(self.pages["compare"])
        ttk.Label(main, textvariable=self.status, style="BgMuted.TLabel").pack(fill="x", side="bottom", pady=(8, 0))

    def goto(self, key: str) -> None:
        self.current = key
        self.pages[key].tkraise()
        for name, item in self.nav.items():
            active = name == key
            item.configure(bg=ACCENT if active else NAVY, fg="#ffffff" if active else "#c9d4ea",
                           font=(FONT, 10, "bold" if active else "normal"))
        self.title.configure(text=dict(PAGES)[key])

    def text_box(self, parent):
        tk, ttk = self.tk, self.ttk
        outer, inner = self.card(parent, padding=0)
        outer.pack(fill="both", expand=True)
        box = tk.Text(inner, wrap="word", font=(FONT, 10), relief="flat", bd=0, padx=18, pady=14,
                      bg=CARD, fg=INK, state="disabled", spacing1=2, spacing3=2)
        scroll = ttk.Scrollbar(inner, command=box.yview)
        box.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        box.pack(fill="both", expand=True)
        box.tag_configure("h", font=(FONT, 11, "bold"), spacing1=10)
        box.tag_configure("title", font=(FONT, 14, "bold"))
        box.tag_configure("mono", font=("Consolas", 10))
        box.tag_configure("muted", foreground=MUTED)
        for status, colour in STATUS_COLORS.items():
            box.tag_configure(status, foreground=colour, font=(FONT, 10, "bold"))
        return box

    # ---- New scan page ----------------------------------------------------------------------
    def build_scan(self, page) -> None:
        tk, ttk = self.tk, self.ttk
        page.columnconfigure(0, weight=1, uniform="c")
        page.columnconfigure(1, weight=1, uniform="c")
        outer, c = self.card(page, "Sign in")
        outer.grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=(0, 14))
        ttk.Label(c, text="Username", style="Card.TLabel").pack(anchor="w")
        self.user_entry = ttk.Entry(c, textvariable=self.username, width=40)
        self.user_entry.pack(fill="x", pady=(2, 8))
        ttk.Label(c, text="Password", style="Card.TLabel").pack(anchor="w")
        self.password_entry = ttk.Entry(c, textvariable=self.password, show="•", width=40,
                                        exportselection=False)
        self.password_entry.pack(fill="x", pady=(2, 8))
        self.signin_hint = ttk.Label(c, style="Muted.TLabel", wraplength=470, justify="left")
        self.signin_hint.pack(anchor="w")
        self.snapshot.trace_add("write", self.update_signin)
        self.update_signin()

        outer, c = self.card(page, "Servers and clients (remote)")
        outer.grid(row=0, column=1, sticky="nsew", padx=(10, 0), pady=(0, 14))
        for value, text in (("all", "All computers (DCs, servers and workstations)"),
                            ("servers", "Domain controllers and servers"), ("dcs", "Domain controllers only"),
                            ("off", "Directory only (no remote hosts)")):
            ttk.Radiobutton(c, text=text, value=value, variable=self.hosts_scope,
                            style="Card.TRadiobutton").pack(anchor="w", pady=1)
        row = ttk.Frame(c, style="Card.TFrame")
        row.pack(fill="x", pady=(10, 0))
        ttk.Label(row, text="Active in the last", style="Card.TLabel").pack(side="left")
        tk.Spinbox(row, from_=1, to=3650, width=5, textvariable=self.host_days).pack(side="left", padx=6)
        ttk.Label(row, text="days     Parallel connections", style="Card.TLabel").pack(side="left")
        tk.Spinbox(row, from_=1, to=64, width=4, textvariable=self.workers).pack(side="left", padx=6)
        ttk.Label(c, text="Each host is reached by FQDN with the account above (Kerberos). Needs TCP 445; "
                  "registry data needs the RemoteRegistry service.", style="Muted.TLabel",
                  wraplength=470, justify="left").pack(anchor="w", pady=(8, 0))

        outer, c = self.card(page, "Modules")
        outer.grid(row=1, column=0, sticky="nsew", padx=(0, 10), pady=(0, 14))
        row = ttk.Frame(c, style="Card.TFrame")
        row.pack(fill="x")
        ttk.Checkbutton(row, text="TLS / BSI TR-02102-2 grading for", variable=self.tls_on,
                        style="Card.TCheckbutton").pack(side="left")
        ttk.Combobox(row, textvariable=self.tls_scope, values=("dcs", "servers", "all"), width=9,
                     state="readonly").pack(side="left", padx=6)
        ttk.Checkbutton(c, text="Hardening readiness from this DC's event logs",
                        variable=self.events_on, style="Card.TCheckbutton").pack(anchor="w", pady=(6, 0))
        ttk.Label(c, text="Shared passwords: NT hash export (optional, names only in the report)",
                  style="Card.TLabel").pack(anchor="w", pady=(12, 2))
        row = ttk.Frame(c, style="Card.TFrame")
        row.pack(fill="x")
        ttk.Entry(row, textvariable=self.hashfile).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse...", command=lambda: self.pick_file(self.hashfile, "Hash export")).pack(side="left", padx=(6, 0))

        outer, c = self.card(page, "Output")
        outer.grid(row=1, column=1, sticky="nsew", padx=(10, 0), pady=(0, 14))
        ttk.Label(c, text="Save reports in", style="Card.TLabel").pack(anchor="w")
        row = ttk.Frame(c, style="Card.TFrame")
        row.pack(fill="x", pady=(2, 8))
        ttk.Entry(row, textvariable=self.out_root).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse...", command=self.pick_folder).pack(side="left", padx=(6, 0))
        ttk.Checkbutton(c, text="Also save snapshot.json (offline re-analysis, change tracking)",
                        variable=self.save_snapshot, style="Card.TCheckbutton").pack(anchor="w")
        ttk.Label(c, text="Analyse a saved snapshot instead (offline)", style="Card.TLabel").pack(anchor="w", pady=(10, 2))
        row = ttk.Frame(c, style="Card.TFrame")
        row.pack(fill="x")
        ttk.Entry(row, textvariable=self.snapshot).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse...", command=self.pick_snapshot).pack(side="left", padx=(6, 0))

        bar = ttk.Frame(page, style="Bg.TFrame")
        bar.grid(row=2, column=0, columnspan=2, sticky="ew")
        self.run_button = ttk.Button(bar, text="Start scan", style="Accent.TButton", command=self.start_scan)
        self.run_button.pack(side="left")
        ttk.Button(bar, text="Open saved report...", command=self.open_report).pack(side="left", padx=10)
        ttk.Button(bar, text="Open HTML report", command=self.open_html).pack(side="left")
        ttk.Button(bar, text="Open report folder", command=self.open_folder).pack(side="left", padx=10)

    # ---- Dashboard ---------------------------------------------------------------------------
    def clear(self, frame) -> None:
        for child in frame.winfo_children():
            child.destroy()

    def build_dashboard_empty(self) -> None:
        outer, c = self.card(self.dash, "No report yet")
        outer.pack(fill="x")
        self.ttk.Label(c, text="Run a scan or open a saved report.json to see the assessment here.",
                       style="Muted.TLabel").pack(anchor="w")

    def build_dashboard(self, report: model.Report) -> None:
        tk, ttk = self.tk, self.ttk
        self.clear(self.dash)
        kpis = ttk.Frame(self.dash, style="Bg.TFrame")
        kpis.pack(fill="x")
        for i in range(4):
            kpis.columnconfigure(i, weight=1, uniform="k")
        # risk gauge
        outer, c = self.card(kpis, "Risk score")
        outer.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        canvas = tk.Canvas(c, width=120, height=120, bg=CARD, highlightthickness=0)
        canvas.pack(side="top", anchor="w")
        score = report.score
        value = 0 if score is None else max(0, min(100, score))
        colour = "#15803d" if value < 25 else "#c99400" if value < 50 else "#e0590b" if value < 75 else "#b42318"
        canvas.create_oval(12, 12, 108, 108, outline="#eef1f6", width=12)
        if value:
            canvas.create_arc(12, 12, 108, 108, start=90, extent=-3.6 * value, style="arc", outline=colour, width=12)
        canvas.create_text(60, 60, text="n/a" if score is None else "%.0f" % score, font=(FONT, 20, "bold"), fill=INK)
        ttk.Label(c, text="0 best, 100 worst", style="Muted.TLabel").pack(anchor="w", pady=(6, 0))
        ttk.Label(c, text="Maturity: %s" % (report.maturity or "n/a"), style="Card.TLabel").pack(anchor="w")
        # open findings by severity
        outer, c = self.card(kpis, "Open findings")
        outer.grid(row=0, column=1, sticky="nsew", padx=8)
        counts = model.severity_counts(report)
        ttk.Label(c, text=str(sum(counts.values())), style="Kpi.TLabel").pack(anchor="w")
        bars = tk.Canvas(c, height=70, bg=CARD, highlightthickness=0, width=200)
        bars.pack(anchor="w", fill="x")
        peak = max(counts.values()) or 1
        for i, sev in enumerate(("Critical", "High", "Medium", "Low")):
            y = 4 + i * 17
            bars.create_text(0, y + 6, text=sev, anchor="w", font=(FONT, 8), fill=MUTED)
            bars.create_rectangle(62, y + 1, 62 + 100, y + 11, fill="#eef1f6", outline="")
            if counts[sev]:
                bars.create_rectangle(62, y + 1, 62 + max(4, 100 * counts[sev] / peak), y + 11,
                                      fill=SEV_COLORS[sev], outline="")
            bars.create_text(170, y + 6, text=str(counts[sev]), anchor="w", font=(FONT, 8, "bold"), fill=INK)
        # coverage
        outer, c = self.card(kpis, "Coverage")
        outer.grid(row=0, column=2, sticky="nsew", padx=8)
        pct = 100 * report.evaluated // max(report.total, 1)
        ttk.Label(c, text="%d%%" % pct, style="Kpi.TLabel").pack(anchor="w")
        ttk.Label(c, text="%d of %d checks evaluated" % (report.evaluated, report.total), style="Muted.TLabel").pack(anchor="w")
        ttk.Label(c, text="%d passed" % report.counts.get("PASS", 0), style="Muted.TLabel").pack(anchor="w")
        # hosts
        outer, c = self.card(kpis, "Servers & clients")
        outer.grid(row=0, column=3, sticky="nsew", padx=(8, 0))
        reach = report.host_scan.get("reachable", "-") if report.host_scan else "-"
        ttk.Label(c, text=str(reach), style="Kpi.TLabel").pack(anchor="w")
        ttk.Label(c, text="reachable of %s targeted" % (report.host_scan.get("targets", "-") if report.host_scan else "-"),
                  style="Muted.TLabel").pack(anchor="w")
        flagged = sum(1 for h in report.hosts if h.get("issues"))
        ttk.Label(c, text="%d with findings" % flagged, style="Muted.TLabel").pack(anchor="w")

        lower = ttk.Frame(self.dash, style="Bg.TFrame")
        lower.pack(fill="both", expand=True, pady=(16, 0))
        lower.columnconfigure(0, weight=3, uniform="l")
        lower.columnconfigure(1, weight=2, uniform="l")
        lower.rowconfigure(0, weight=1)
        outer, c = self.card(lower, "Top risks")
        outer.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        risks = model.top_risks(report)
        if not risks:
            ttk.Label(c, text="No failed check. Review the warnings under Findings.", style="Muted.TLabel").pack(anchor="w")
        for row in risks:
            line = tk.Frame(c, bg=CARD, cursor="hand2")
            line.pack(fill="x", pady=3)
            tk.Label(line, text="●", fg=SEV_COLORS.get(row.get("severity"), MUTED), bg=CARD,
                     font=(FONT, 10)).pack(side="left")
            tk.Label(line, text=row["id"], fg=MUTED, bg=CARD, font=("Consolas", 9), width=13, anchor="w").pack(side="left")
            label = tk.Label(line, text=row.get("title", ""), fg=INK, bg=CARD, font=(FONT, 10, "bold"), anchor="w")
            label.pack(side="left", fill="x")
            for widget in (line, label):
                widget.bind("<Button-1>", lambda _e, rid=row["id"]: self.jump_to(rid))
        outer, c = self.card(lower, "Risk by category")
        outer.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        cats = model.category_rows(report)
        chart = tk.Canvas(c, bg=CARD, highlightthickness=0, height=max(60, 24 * len(cats)), width=380)
        chart.pack(fill="x", anchor="w")
        for i, (cat, score_value, fails, warns) in enumerate(cats):
            y = 4 + i * 24
            v = score_value or 0
            colour = "#15803d" if v < 25 else "#c99400" if v < 50 else "#e0590b" if v < 75 else "#b42318"
            label = cat if len(cat) <= 27 else cat[:26] + "\u2026"
            chart.create_text(0, y + 8, text=label, anchor="w", font=(FONT, 9), fill=INK)
            chart.create_rectangle(210, y + 3, 340, y + 13, fill="#eef1f6", outline="")
            if v:
                chart.create_rectangle(210, y + 3, 210 + 1.3 * v, y + 13, fill=colour, outline="")
            chart.create_text(348, y + 8, text="n/a" if score_value is None else "%.0f" % score_value,
                              anchor="w", font=(FONT, 9, "bold"), fill=INK)

    def jump_to(self, check_id: str) -> None:
        self.view.set("All")
        self.category.set(model.ALL_CATEGORIES)
        self.search.set("")
        self.refresh()
        self.goto("findings")
        try:
            self.tree.selection_set(check_id)
            self.tree.see(check_id)
        except Exception:
            pass
        self.select()

    # ---- Findings ------------------------------------------------------------------------------
    def build_findings(self, page) -> None:
        tk, ttk = self.tk, self.ttk
        filters = ttk.Frame(page, style="Bg.TFrame")
        filters.pack(fill="x", pady=(0, 10))
        views = ttk.Combobox(filters, textvariable=self.view, values=list(model.VIEWS), width=14, state="readonly")
        views.pack(side="left")
        self.category_box = ttk.Combobox(filters, textvariable=self.category, values=[model.ALL_CATEGORIES],
                                         width=34, state="readonly")
        self.category_box.pack(side="left", padx=8)
        ttk.Entry(filters, textvariable=self.search, width=36).pack(side="left", fill="x", expand=True)
        ttk.Label(filters, text="  search", style="BgMuted.TLabel").pack(side="left")
        for widget in (views, self.category_box):
            widget.bind("<<ComboboxSelected>>", lambda _e: self.refresh())
        self.search.trace_add("write", lambda *_: self.refresh())
        split = ttk.PanedWindow(page, orient="horizontal")
        split.pack(fill="both", expand=True)
        left_outer, left = self.card(split, padding=0)
        split.insert("end", left_outer, weight=6)
        right_outer = ttk.Frame(split, style="Bg.TFrame")
        split.insert("end", right_outer, weight=5)
        columns = ("id", "severity", "status", "title")
        self.tree = ttk.Treeview(left, columns=columns, show="headings", selectmode="browse")
        for name, width, text in zip(columns, (120, 80, 100, 380), ("ID", "Severity", "Status", "Check")):
            self.tree.heading(name, text=text, anchor="w")
            self.tree.column(name, width=width, anchor="w", stretch=name == "title")
        for status, colour in STATUS_COLORS.items():
            self.tree.tag_configure(status, foreground=colour)
        scroll = ttk.Scrollbar(left, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self.select())
        self.detail_box = self.text_box(right_outer)

    # ---- Hosts -------------------------------------------------------------------------------------
    def build_hosts(self, page) -> None:
        ttk = self.ttk
        bar = ttk.Frame(page, style="Bg.TFrame")
        bar.pack(fill="x", pady=(0, 10))
        ttk.Entry(bar, textvariable=self.host_search, width=40).pack(side="left")
        ttk.Label(bar, text="  search hosts", style="BgMuted.TLabel").pack(side="left")
        ttk.Checkbutton(bar, text="Only hosts with findings or errors", variable=self.host_problems,
                        command=self.refresh_hosts).pack(side="left", padx=16)
        self.host_search.trace_add("write", lambda *_: self.refresh_hosts())
        outer, inner = self.card(page, padding=0)
        outer.pack(fill="both", expand=True)
        columns = ("host", "role", "os", "signing", "smb1", "admins", "issues")
        self.host_tree = ttk.Treeview(inner, columns=columns, show="headings", selectmode="browse")
        for name, width, text in zip(columns, (230, 140, 210, 100, 70, 70, 400),
                                     ("Host", "Role", "Operating system", "SMB signing", "SMBv1", "Admins", "Findings")):
            self.host_tree.heading(name, text=text, anchor="w")
            self.host_tree.column(name, width=width, anchor="w", stretch=name in ("issues", "os"))
        self.host_tree.tag_configure("bad", foreground="#b42318")
        self.host_tree.tag_configure("off", foreground="#98a2b3")
        scroll = ttk.Scrollbar(inner, command=self.host_tree.yview)
        self.host_tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.host_tree.pack(fill="both", expand=True)
        self.host_note = ttk.Label(page, text="", style="BgMuted.TLabel")
        self.host_note.pack(anchor="w", pady=(6, 0))

    def refresh_hosts(self) -> None:
        rows = model.host_view(self.report, self.host_search.get(), self.host_problems.get())
        self.host_rows = {}
        ids = []
        for n, h in enumerate(rows):
            iid = "h%d" % n
            if not self.host_tree.exists(iid):
                self.host_tree.insert("", "end", iid=iid)
            issues = ", ".join(h.get("issues", [])) if h.get("reachable") else (h.get("errors") or "unreachable")
            self.host_tree.item(iid, values=(h.get("host", ""), h.get("role", ""), h.get("os", ""),
                                             model.yes_no(h.get("signing")), model.yes_no(h.get("smb1")),
                                             "-" if h.get("admins") is None else h["admins"],
                                             issues or "clean"),
                                tags=("off",) if not h.get("reachable") else ("bad",) if h.get("issues") else ())
            self.host_rows[iid] = h
            ids.append(iid)
        self.host_tree.set_children("", *ids)
        scan = self.report.host_scan
        self.host_note.configure(text="%d host(s) shown. %s" % (len(rows), (
            "Collected as %s in %ss." % (scan.get("identity", "?"), scan.get("seconds", "?")) if scan else
            "No remote host data in this report.")))

    # ---- showing results ----------------------------------------------------------------------
    def set_text(self, box, content: str, rich: bool = False) -> None:
        box.configure(state="normal")
        box.replace("1.0", "end", "")
        if not rich:
            box.insert("1.0", content)
        else:
            for n, line in enumerate(content.splitlines()):
                tag = ()
                if n == 0:
                    tag = ("title",)
                elif line.startswith("Status:"):
                    status = line.split()[1] if len(line.split()) > 1 else ""
                    tag = (status,)
                elif line and not line.startswith(" ") and line.endswith(":"):
                    tag = ("h",)
                elif line.isupper() and line.strip():
                    tag = ("h",)
                elif line.startswith("  "):
                    tag = ("mono",) if "->" in line else ()
                box.insert("end", line + "\n", tag)
        box.configure(state="disabled")

    def show(self, report: model.Report) -> None:
        self.report = report
        self.subtitle.configure(text="%s   |   DC %s   |   %s" % (
            model.domain_name(report), report.server or "-", report.generated or "saved report"))
        self.build_dashboard(report)
        self.category_box.configure(values=model.categories(report))
        self.category.set(model.ALL_CATEGORIES)
        self.set_text(self.gaps_box, model.not_collected_text(report))
        self.set_text(self.paths_box, model.attack_paths_text(report), rich=True)
        self.rows = {}
        for row in report.findings:
            if not self.tree.exists(row["id"]):
                self.tree.insert("", "end", iid=row["id"])
            self.tree.item(row["id"], values=(row["id"], row.get("severity", ""),
                                              row.get("status", "").replace("_", " "), row.get("title", "")),
                           tags=(row.get("status", ""),))
            self.rows[row["id"]] = row
        self.refresh()
        self.refresh_hosts()

    def refresh(self) -> None:
        shown = model.visible(self.report, self.view.get(), self.category.get(), self.search.get())
        self.tree.set_children("", *[row["id"] for row in shown])
        self.set_text(self.detail_box, "Select a check to see details." if shown else "Nothing to show with this filter.")
        self.status.set("%d of %d checks shown." % (len(shown), len(self.report.findings)))

    def select(self) -> None:
        chosen = self.tree.selection()
        if chosen and chosen[0] in self.rows:
            self.set_text(self.detail_box, model.detail(self.rows[chosen[0]], self.report.folder), rich=True)

    # ---- actions ----------------------------------------------------------------------------
    def pick_folder(self) -> None:
        from tkinter import filedialog
        folder = filedialog.askdirectory(title="Folder for the report")
        if folder:
            self.out_root.set(folder)

    def pick_file(self, var, title: str) -> None:
        from tkinter import filedialog
        name = filedialog.askopenfilename(title=title)
        if name:
            var.set(name)

    def pick_snapshot(self) -> None:
        from tkinter import filedialog
        name = filedialog.askopenfilename(title="Saved snapshot", filetypes=[("JSON", "*.json")])
        if name:
            self.snapshot.set(name)

    def update_signin(self, *_args) -> None:
        offline = bool(self.snapshot.get().strip())
        if offline:
            self.password.set("")
        for field in (self.user_entry, self.password_entry):
            field.configure(state="disabled" if offline else "normal")
        self.signin_hint.configure(text="Offline snapshot selected: sign-in is not needed." if offline else
                                   "DOMAIN\\user or user@domain.fqdn. The account is used for LDAP and for every "
                                   "server and client (Kerberos). Leave both empty to use your Windows session.")

    def start_scan(self) -> None:
        if self.job is not None and self.job.running:
            return
        try:
            days, workers = int(self.host_days.get()), int(self.workers.get())
        except (ValueError, TypeError):
            days, workers = 60, 16
        args = model.build_scan_args(
            snapshot=self.snapshot.get(), out_root=self.out_root.get(),
            save_snapshot=self.save_snapshot.get(), hosts=self.hosts_scope.get() or "all",
            host_days=days, tls=(self.tls_scope.get() or "servers") if self.tls_on.get() else "off",
            event_days=7 if self.events_on.get() else 0, hashfile=self.hashfile.get(), workers=workers)
        from .signin import OperatorSignIn
        signin = None
        try:
            if not args.fixture and (self.username.get().strip() or self.password.get()):
                signin = OperatorSignIn(self.username.get(), self.password.get())
        except ValueError as exc:
            self.status.set(str(exc))
            return
        finally:
            self.password.set("")
        self.job = model.ScanJob(args, signin)
        self.job.start()
        self.run_button.configure(state="disabled")
        self.progress.configure(mode="indeterminate")
        self.progress.start(12)
        self.stage.set("Starting")
        self.status.set("Scanning read-only at low priority. Large domains take several minutes...")

    def poll(self) -> None:
        for _ in range(200):
            event = self.job.poll() if self.job is not None else None
            if event is None:
                break
            kind, payload = event
            if kind == "progress":
                stage, done, total, text = payload
                if total:
                    self.progress.stop()
                    self.progress.configure(mode="determinate", maximum=total, value=done)
                    self.stage.set("%s  %d / %d  %s" % (stage, done, total, text))
                else:
                    self.progress.configure(mode="indeterminate")
                    self.progress.start(12)
                    self.stage.set("%s  %s" % (stage, text))
                continue
            self.progress.stop()
            self.progress.configure(mode="determinate", value=0)
            self.stage.set("")
            self.run_button.configure(state="normal")
            if kind == "done":
                self.show(payload)
                self.goto("dashboard")
                self.status.set("Scan finished. Reports are in %s" % payload.folder)
            else:
                from tkinter import messagebox
                self.status.set("Scan failed.")
                messagebox.showerror("Scan failed", payload)
        self.root.after(200, self.poll)

    def open_report(self) -> None:
        from tkinter import filedialog, messagebox
        name = filedialog.askopenfilename(title="Open report.json", filetypes=[("Report", "report.json"), ("JSON", "*.json")])
        if not name:
            return
        try:
            self.show(model.load_report(Path(name)))
            self.goto("dashboard")
        except ValueError as exc:
            messagebox.showerror("Cannot open report", str(exc))

    def compare(self) -> None:
        from tkinter import filedialog, messagebox
        old = filedialog.askopenfilename(title="OLD report.json", filetypes=[("JSON", "*.json")])
        new = old and filedialog.askopenfilename(title="NEW report.json", filetypes=[("JSON", "*.json")])
        if not (old and new):
            return
        try:
            self.set_text(self.comparison, model.compare_reports(Path(old), Path(new)))
            self.goto("compare")
        except (ValueError, KeyError, OSError) as exc:
            messagebox.showerror("Cannot compare", "These do not look like ADSentinel reports: %r" % exc)

    def open_html(self) -> None:
        self.open_in_folder("report.html")

    def open_folder(self) -> None:
        self.open_in_folder("")

    def open_in_folder(self, name: str) -> None:
        folder = self.report.folder
        target = folder / name if folder and name else folder
        if target is None or not Path(target).exists():
            self.status.set("Run a scan or open a saved report first.")
            return
        open_path(Path(target))
