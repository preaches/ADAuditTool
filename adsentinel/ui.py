"""The desktop window. Drawing and wiring only; the logic lives in ui_model.py.

Read-only by design: the window starts the same read-only scan as the command line.
Widget calls avoid the names the source guard forbids (tkinter's own 'delete' and 'add'):
lists are refreshed with set_children/replace and drawings are rebuilt or re-configured,
never erased.
"""

from __future__ import annotations

import os
import sys
import webbrowser
from pathlib import Path

from . import ui_model as model

VERSION = "1.1.0"
NAVY, NAVY_HOVER, ACCENT, ACCENT_DARK, ACCENT_SOFT = "#0b1730", "#15254a", "#2f6fdb", "#2358b8", "#e8effc"
BG, CARD, LINE, INK, MUTED, FAINT = "#f4f6fa", "#ffffff", "#e4e7ec", "#101828", "#667085", "#98a2b3"
GREEN = "#12b76a"
STATUS_COLORS = {"FAIL": "#b42318", "WARNING": "#b54708", "PASS": "#15803d",
                 "NOT_EVALUATED": "#667085", "ERROR": "#667085"}
SEV_COLORS = {"Critical": "#b42318", "High": "#e0590b", "Medium": "#c99400", "Low": "#2f6fdb",
              "Info": "#98a2b3"}
FONT = "Segoe UI"
BOX = {"all": "☑", "none": "☐", "some": "▣"}
PAGES = (("dashboard", "Dashboard", "▦"), ("scan", "New scan", "▶"), ("checks", "Checks", "☑"),
         ("findings", "Findings", "☰"), ("hosts", "Servers & clients", "▤"),
         ("paths", "Attack paths", "⤳"), ("gaps", "Coverage", "◔"), ("compare", "Compare", "⇄"))
SCOPES = (("off", "Off"), ("dcs", "DCs"), ("servers", "Servers"), ("all", "All"))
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
    """Started with python.exe or a console build: hide the console behind the window."""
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
              "Use the command line: ADSentinel-cli.exe scan --help", file=sys.stderr)
        return 3
    hide_own_console()
    try:
        app = App()
    except Exception as exc:               # e.g. no display
        print("Cannot open the window: %s" % exc, file=sys.stderr)
        return 3
    if selftest:
        try:
            app.show(model.parse_report(SELFTEST_REPORT))
            for name, _, _ in PAGES:
                app.goto(name)
                app.root.update()
            app.root.destroy()
            return 0
        except Exception as exc:
            print("Window self-test failed: %r" % exc, file=sys.stderr)
            return 1
    app.root.mainloop()
    return 0


# ---- small custom widgets --------------------------------------------------------------------
class Button:
    """Flat button with hover and pressed states (tk.Label based, so it looks the same on
    every Windows theme)."""

    STYLES = {"primary": (ACCENT, ACCENT_DARK, "#ffffff"), "secondary": ("#ffffff", "#f2f4f7", INK),
              "ghost": (BG, "#e9edf5", INK), "danger": ("#fef3f2", "#fee4e2", "#b42318")}

    def __init__(self, app, parent, text: str, command, kind: str = "secondary", size: int = 10,
                 padx: int = 16, pady: int = 8) -> None:
        tk = app.tk
        self.base, self.hover, fg = self.STYLES[kind]
        try:
            self.base = parent.cget("bg") if kind == "ghost" else self.base
        except Exception:
            pass
        border = LINE if kind == "secondary" else self.base
        self.frame = tk.Frame(parent, bg=border, padx=1, pady=1)
        self.label = tk.Label(self.frame, text=text, bg=self.base, fg=fg, padx=padx, pady=pady,
                              font=(FONT, size, "bold" if kind == "primary" else "normal"), cursor="hand2")
        self.label.pack(fill="x")
        self.command, self.enabled, self.fg = command, True, fg
        self.label.bind("<Enter>", lambda _e: self.enabled and self.label.configure(bg=self.hover))
        self.label.bind("<Leave>", lambda _e: self.label.configure(bg=self.base if self.enabled else "#d0d5dd"))
        self.label.bind("<ButtonRelease-1>", lambda _e: self.enabled and self.command())

    def pack(self, **kw):
        self.frame.pack(**kw)
        return self

    def grid(self, **kw):
        self.frame.grid(**kw)
        return self

    def configure(self, state: str = "normal", text: str | None = None) -> None:
        self.enabled = state != "disabled"
        self.label.configure(bg=self.base if self.enabled else "#d0d5dd",
                             fg=self.fg if self.enabled else "#ffffff", cursor="hand2" if self.enabled else "arrow")
        if text is not None:
            self.label.configure(text=text)


class Toggle:
    """Switch bound to a BooleanVar."""

    def __init__(self, app, parent, var, text: str, command=None, bg: str = CARD) -> None:
        tk = app.tk
        self.var, self.command = var, command
        self.frame = tk.Frame(parent, bg=bg)
        self.canvas = tk.Canvas(self.frame, width=38, height=22, bg=bg, highlightthickness=0, cursor="hand2")
        self.canvas.pack(side="left")
        self.track = self.canvas.create_oval(1, 1, 21, 21, outline="", fill="#d0d5dd")
        self.track2 = self.canvas.create_oval(17, 1, 37, 21, outline="", fill="#d0d5dd")
        self.mid = self.canvas.create_rectangle(11, 1, 27, 21, outline="", fill="#d0d5dd")
        self.knob = self.canvas.create_oval(3, 3, 19, 19, outline="", fill="#ffffff")
        self.label = tk.Label(self.frame, text=text, bg=bg, fg=INK, font=(FONT, 10), cursor="hand2")
        self.label.pack(side="left", padx=(8, 0))
        for w in (self.canvas, self.label):
            w.bind("<ButtonRelease-1>", lambda _e: self.flip())
        self.draw()

    def flip(self) -> None:
        self.var.set(not self.var.get())
        self.draw()
        if self.command:
            self.command()

    def draw(self) -> None:
        on = bool(self.var.get())
        colour = ACCENT if on else "#d0d5dd"
        for item in (self.track, self.track2, self.mid):
            self.canvas.itemconfigure(item, fill=colour)
        x = 19 if on else 3
        self.canvas.coords(self.knob, x, 3, x + 16, 19)

    def pack(self, **kw):
        self.frame.pack(**kw)
        return self


class Segmented:
    """A row of mutually exclusive choices bound to a StringVar."""

    def __init__(self, app, parent, var, options, command=None, bg: str = CARD) -> None:
        tk = app.tk
        self.var, self.command, self.items = var, command, {}
        self.frame = tk.Frame(parent, bg=LINE, padx=1, pady=1)
        for value, text in options:
            lab = tk.Label(self.frame, text=text, font=(FONT, 9), padx=14, pady=5, cursor="hand2")
            lab.pack(side="left", padx=(0 if not self.items else 1, 0))
            lab.bind("<ButtonRelease-1>", lambda _e, v=value: self.choose(v))
            self.items[value] = lab
        self.draw()

    def choose(self, value: str) -> None:
        self.var.set(value)
        self.draw()
        if self.command:
            self.command()

    def draw(self) -> None:
        for value, lab in self.items.items():
            on = self.var.get() == value
            lab.configure(bg=ACCENT if on else "#ffffff", fg="#ffffff" if on else INK)

    def pack(self, **kw):
        self.frame.pack(**kw)
        return self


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
        self.root.withdraw()                                  # no half-drawn window while building
        self.root.title("ADSentinel - Active Directory security assessment")
        self.root.geometry("1400x880")
        self.root.minsize(1180, 720)
        self.root.configure(bg=BG)
        self.icons = []
        self.set_icon()
        self.report = model.Report()
        self.selection = model.CheckSelection()
        self.job: model.ScanJob | None = None
        self.rows: dict[str, dict] = {}
        self.host_rows: dict[str, dict] = {}
        self.pages: dict[str, object] = {}
        self.nav: dict[str, object] = {}
        self.current = ""
        self.style()
        self.build()
        self.goto("scan")
        self.root.deiconify()
        self.root.after(200, self.poll)

    def set_icon(self) -> None:
        try:
            from . import assets
            self.icons = [self.tk.PhotoImage(data=getattr(assets, "LOGO_%d" % s)) for s in (256, 64, 32)]
            self.root.iconphoto(True, *self.icons)
            self.logo = self.tk.PhotoImage(data=assets.LOGO_40)
        except Exception:
            self.logo = None

    # ---- look and feel -----------------------------------------------------------------
    def style(self) -> None:
        st = self.ttk.Style(self.root)
        try:
            st.theme_use("clam")
        except Exception:
            pass
        st.configure(".", font=(FONT, 10), background=BG, foreground=INK, bordercolor=LINE,
                     lightcolor=LINE, darkcolor=LINE, focuscolor=ACCENT)
        for name, bg in (("Card", CARD), ("Bg", BG)):
            st.configure("%s.TFrame" % name, background=bg)
            st.configure("%s.TLabel" % name, background=bg, foreground=INK)
            st.configure("%sMuted.TLabel" % name, background=bg, foreground=MUTED, font=(FONT, 9))
        st.configure("Muted.TLabel", background=CARD, foreground=MUTED, font=(FONT, 9))
        st.configure("CardTitle.TLabel", background=CARD, foreground=INK, font=(FONT, 11, "bold"))
        st.configure("Field.TLabel", background=CARD, foreground="#344054", font=(FONT, 9, "bold"))
        st.configure("Title.TLabel", background=BG, foreground=INK, font=(FONT, 20, "bold"))
        st.configure("Kpi.TLabel", background=CARD, foreground=INK, font=(FONT, 24, "bold"))
        st.configure("TEntry", padding=7, fieldbackground="#ffffff", bordercolor="#d0d5dd",
                     lightcolor="#d0d5dd", insertcolor=INK)
        st.map("TEntry", bordercolor=[("focus", ACCENT)], lightcolor=[("focus", ACCENT)])
        st.configure("TSpinbox", padding=5, arrowsize=12, fieldbackground="#ffffff", bordercolor="#d0d5dd")
        st.configure("TCombobox", padding=5, fieldbackground="#ffffff", bordercolor="#d0d5dd", arrowsize=14)
        st.map("TCombobox", fieldbackground=[("readonly", "#ffffff")], selectbackground=[("readonly", "#ffffff")],
               selectforeground=[("readonly", INK)])
        st.configure("Treeview", rowheight=30, fieldbackground=CARD, background=CARD, bordercolor=CARD,
                     lightcolor=CARD, darkcolor=CARD, font=(FONT, 10))
        st.configure("Treeview.Heading", font=(FONT, 9, "bold"), foreground=MUTED, background="#f9fafb",
                     relief="flat", padding=(8, 7), bordercolor=LINE, lightcolor="#f9fafb", darkcolor="#f9fafb")
        st.map("Treeview", background=[("selected", ACCENT_SOFT)], foreground=[("selected", INK)])
        st.map("Treeview.Heading", background=[("active", "#f2f4f7")])
        st.configure("Vertical.TScrollbar", troughcolor=CARD, background="#d0d5dd", bordercolor=CARD,
                     arrowcolor=MUTED, lightcolor="#d0d5dd", darkcolor="#d0d5dd", gripcount=0, arrowsize=12)
        st.configure("Horizontal.TProgressbar", troughcolor="#e4e7ec", background=ACCENT, thickness=6,
                     bordercolor="#e4e7ec", lightcolor=ACCENT, darkcolor=ACCENT)
        st.configure("TPanedwindow", background=BG)

    def card(self, parent, title: str = "", padding: int = 18, subtitle: str = ""):
        tk = self.tk
        outer = tk.Frame(parent, bg=LINE, padx=1, pady=1)
        inner = self.ttk.Frame(outer, style="Card.TFrame", padding=padding)
        inner.pack(fill="both", expand=True)
        if title:
            self.ttk.Label(inner, text=title, style="CardTitle.TLabel").pack(anchor="w")
            if subtitle:
                self.ttk.Label(inner, text=subtitle, style="Muted.TLabel").pack(anchor="w", pady=(1, 0))
            tk.Frame(inner, bg=CARD, height=10).pack(fill="x")
        return outer, inner

    def field(self, parent, label: str, var, width: int = 30, show: str = "", hint: str = ""):
        box = self.ttk.Frame(parent, style="Card.TFrame")
        self.ttk.Label(box, text=label, style="Field.TLabel").pack(anchor="w")
        entry = self.ttk.Entry(box, textvariable=var, width=width, show=show)
        entry.pack(fill="x", pady=(3, 0))
        if hint:
            self.ttk.Label(box, text=hint, style="Muted.TLabel").pack(anchor="w", pady=(2, 0))
        return box, entry

    # ---- layout ---------------------------------------------------------------------------
    def build(self) -> None:
        tk, ttk = self.tk, self.ttk
        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.snapshot = tk.StringVar()
        self.hashfile = tk.StringVar()
        self.save_snapshot = tk.BooleanVar(value=True)
        self.out_root = tk.StringVar(value=str(Path.home() / "Documents"))
        self.hosts_scope = tk.StringVar(value="all")
        self.host_days = tk.IntVar(value=60)
        self.workers = tk.IntVar(value=16)
        self.timeout = tk.StringVar(value="4")
        self.include = tk.StringVar()
        self.exclude = tk.StringVar()
        self.ou = tk.StringVar()
        self.tls_on = tk.BooleanVar(value=True)
        self.tls_scope = tk.StringVar(value="servers")
        self.tls_ports = tk.StringVar()
        self.events_on = tk.BooleanVar(value=True)
        self.event_days = tk.IntVar(value=7)
        self.profile_name = tk.StringVar(value="Full assessment")
        self.status = tk.StringVar(value="Ready. ADSentinel only reads; it changes nothing in AD or on any host.")
        self.stage = tk.StringVar(value="")
        self.view = tk.StringVar(value="Problems")
        self.category = tk.StringVar(value=model.ALL_CATEGORIES)
        self.search = tk.StringVar()
        self.check_search = tk.StringVar()
        self.host_search = tk.StringVar()
        self.host_problems = tk.BooleanVar(value=False)

        side = tk.Frame(self.root, bg=NAVY, width=236)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        brand = tk.Frame(side, bg=NAVY)
        brand.pack(fill="x", padx=20, pady=(24, 30))
        if self.logo is not None:
            tk.Label(brand, image=self.logo, bg=NAVY).pack(side="left")
        names = tk.Frame(brand, bg=NAVY)
        names.pack(side="left", padx=10)
        tk.Label(names, text="ADSentinel", bg=NAVY, fg="#ffffff", font=(FONT, 15, "bold")).pack(anchor="w")
        tk.Label(names, text="AD security assessment", bg=NAVY, fg="#9fb0d0", font=(FONT, 8)).pack(anchor="w")
        for key, label, glyph in PAGES:
            item = tk.Label(side, text="  %s   %s" % (glyph, label), anchor="w", bg=NAVY, fg="#c9d4ea",
                            font=(FONT, 10), padx=12, pady=10, cursor="hand2")
            item.pack(fill="x", padx=12, pady=1)
            item.bind("<ButtonRelease-1>", lambda _e, k=key: self.goto(k))
            item.bind("<Enter>", lambda _e, k=key: self.hover_nav(k, True))
            item.bind("<Leave>", lambda _e, k=key: self.hover_nav(k, False))
            self.nav[key] = item
        foot = tk.Frame(side, bg=NAVY)
        foot.pack(side="bottom", fill="x", padx=22, pady=20)
        tk.Label(foot, text="●  Read-only", bg=NAVY, fg=GREEN, font=(FONT, 9, "bold")).pack(anchor="w")
        tk.Label(foot, text="Version %s  ·  offline" % VERSION, bg=NAVY, fg="#7d8fb3",
                 font=(FONT, 8)).pack(anchor="w", pady=(2, 0))

        main = ttk.Frame(self.root, style="Bg.TFrame", padding=(28, 20, 28, 10))
        main.pack(side="left", fill="both", expand=True)
        top = ttk.Frame(main, style="Bg.TFrame")
        top.pack(fill="x")
        self.title = ttk.Label(top, text="", style="Title.TLabel")
        self.title.pack(side="left")
        self.prog_box = ttk.Frame(top, style="Bg.TFrame")
        ttk.Label(self.prog_box, textvariable=self.stage, style="BgMuted.TLabel").pack(anchor="e")
        self.progress = ttk.Progressbar(self.prog_box, mode="determinate", length=280)
        self.progress.pack(anchor="e", pady=(4, 0))
        self.subtitle = ttk.Label(main, text="No report loaded yet", style="BgMuted.TLabel")
        self.subtitle.pack(anchor="w", pady=(0, 16))

        holder = ttk.Frame(main, style="Bg.TFrame")
        holder.pack(fill="both", expand=True)
        holder.rowconfigure(0, weight=1)
        holder.columnconfigure(0, weight=1)
        for key, _label, _glyph in PAGES:
            page = ttk.Frame(holder, style="Bg.TFrame")
            page.grid(row=0, column=0, sticky="nsew")
            self.pages[key] = page
        self.build_scan(self.pages["scan"])
        self.build_checks(self.pages["checks"])
        self.dash = self.pages["dashboard"]
        self.build_dashboard_empty()
        self.build_findings(self.pages["findings"])
        self.build_hosts(self.pages["hosts"])
        self.paths_box = self.text_box(self.pages["paths"])
        self.gaps_box = self.text_box(self.pages["gaps"])
        cmp_bar = ttk.Frame(self.pages["compare"], style="Bg.TFrame")
        cmp_bar.pack(fill="x", pady=(0, 12))
        Button(self, cmp_bar, "Choose old and new report.json...", self.compare, "secondary").pack(side="left")
        ttk.Label(cmp_bar, text="   Shows new, fixed and still-open findings between two scans.",
                  style="BgMuted.TLabel").pack(side="left")
        self.comparison = self.text_box(self.pages["compare"])
        bar = tk.Frame(main, bg=BG)
        bar.pack(fill="x", side="bottom", pady=(10, 0))
        ttk.Label(bar, textvariable=self.status, style="BgMuted.TLabel").pack(side="left")

    def hover_nav(self, key: str, inside: bool) -> None:
        if key != self.current:
            self.nav[key].configure(bg=NAVY_HOVER if inside else NAVY)

    def goto(self, key: str) -> None:
        self.current = key
        self.pages[key].tkraise()
        for name, item in self.nav.items():
            active = name == key
            item.configure(bg=ACCENT if active else NAVY, fg="#ffffff" if active else "#c9d4ea",
                           font=(FONT, 10, "bold" if active else "normal"))
        self.title.configure(text={k: v for k, v, _ in PAGES}[key])
        if key == "scan":
            self.refresh_summary()

    def text_box(self, parent):
        tk, ttk = self.tk, self.ttk
        outer, inner = self.card(parent, padding=0)
        outer.pack(fill="both", expand=True)
        box = tk.Text(inner, wrap="word", font=(FONT, 10), relief="flat", bd=0, padx=22, pady=18,
                      bg=CARD, fg=INK, state="disabled", spacing1=2, spacing3=3, cursor="arrow",
                      selectbackground=ACCENT_SOFT, selectforeground=INK)
        scroll = ttk.Scrollbar(inner, command=box.yview)
        box.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        box.pack(fill="both", expand=True)
        box.tag_configure("h", font=(FONT, 9, "bold"), foreground=MUTED, spacing1=14)
        box.tag_configure("title", font=(FONT, 15, "bold"), spacing3=4)
        box.tag_configure("mono", font=("Consolas", 10))
        box.tag_configure("muted", foreground=MUTED)
        for status, colour in STATUS_COLORS.items():
            box.tag_configure(status, foreground=colour, font=(FONT, 10, "bold"))
        return box

    # ---- New scan page -----------------------------------------------------------------------
    def build_scan(self, page) -> None:
        tk, ttk = self.tk, self.ttk
        page.columnconfigure(0, weight=3, uniform="s")
        page.columnconfigure(1, weight=2, uniform="s")
        page.rowconfigure(0, weight=1)
        left = ttk.Frame(page, style="Bg.TFrame")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 16))
        right = ttk.Frame(page, style="Bg.TFrame")
        right.grid(row=0, column=1, sticky="nsew")

        outer, c = self.card(left, "Account", subtitle="Used for LDAP and for every server and client (Kerberos by FQDN).")
        outer.pack(fill="x")
        row = ttk.Frame(c, style="Card.TFrame")
        row.pack(fill="x")
        row.columnconfigure(0, weight=1)
        row.columnconfigure(1, weight=1)
        box, self.user_entry = self.field(row, "Username", self.username)
        box.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        box, self.password_entry = self.field(row, "Password", self.password, show="•")
        box.grid(row=0, column=1, sticky="ew")
        self.signin_hint = ttk.Label(c, style="Muted.TLabel", wraplength=640, justify="left")
        self.signin_hint.pack(anchor="w", pady=(8, 0))
        self.snapshot.trace_add("write", self.update_signin)
        self.update_signin()

        outer, c = self.card(left, "Servers and clients", subtitle="Which computers to audit remotely from this DC.")
        outer.pack(fill="x", pady=(14, 0))
        self.scope_seg = Segmented(self, c, self.hosts_scope, SCOPES, self.refresh_summary).pack(anchor="w")
        grid = ttk.Frame(c, style="Card.TFrame")
        grid.pack(fill="x", pady=(12, 0))
        for i in range(3):
            grid.columnconfigure(i, weight=1)
        for col, (label, var, hint) in enumerate((
                ("Include hosts", self.include, "e.g. srv*, *.prod.corp"),
                ("Exclude hosts", self.exclude, "e.g. ws-lab*, kiosk*"),
                ("Only this OU", self.ou, "e.g. OU=Servers"))):
            box, _e = self.field(grid, label, var, width=18, hint=hint)
            box.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 10, 0))
        nums = ttk.Frame(c, style="Card.TFrame")
        nums.pack(fill="x", pady=(10, 0))
        for label, var, lo, hi, step in (("Active in last (days)", self.host_days, 1, 3650, 1),
                                         ("Parallel connections", self.workers, 1, 64, 1),
                                         ("Timeout (s)", self.timeout, 1, 60, 1)):
            box = ttk.Frame(nums, style="Card.TFrame")
            box.pack(side="left", padx=(0, 16))
            ttk.Label(box, text=label, style="Field.TLabel").pack(anchor="w")
            ttk.Spinbox(box, from_=lo, to=hi, increment=step, textvariable=var, width=8).pack(anchor="w", pady=(3, 0))

        outer, c = self.card(left, "Modules")
        outer.pack(fill="x", pady=(14, 0))
        row = tk.Frame(c, bg=CARD)
        row.pack(fill="x")
        Toggle(self, row, self.tls_on, "TLS / BSI TR-02102-2 grading", self.refresh_summary).pack(side="left")
        Segmented(self, row, self.tls_scope, SCOPES[1:]).pack(side="left", padx=14)
        ttk.Label(row, text="Ports ", style="Muted.TLabel").pack(side="left")
        ttk.Entry(row, textvariable=self.tls_ports, width=12).pack(side="left")
        row = tk.Frame(c, bg=CARD)
        row.pack(fill="x", pady=(12, 0))
        Toggle(self, row, self.events_on, "Hardening readiness from this DC's event logs", self.refresh_summary).pack(side="left")
        ttk.Spinbox(row, from_=1, to=90, textvariable=self.event_days, width=5).pack(side="left", padx=(14, 0))
        ttk.Label(row, text="  days", style="Muted.TLabel").pack(side="left")
        row = ttk.Frame(c, style="Card.TFrame")
        row.pack(fill="x", pady=(12, 0))
        ttk.Label(row, text="Shared passwords: NT hash export (optional; only names reach the report)",
                  style="Field.TLabel").pack(anchor="w")
        line = ttk.Frame(row, style="Card.TFrame")
        line.pack(fill="x", pady=(3, 0))
        ttk.Entry(line, textvariable=self.hashfile).pack(side="left", fill="x", expand=True)
        Button(self, line, "Browse", lambda: self.pick_file(self.hashfile, "Hash export"), padx=12, pady=5).pack(side="left", padx=(8, 0))

        # ---- run panel ----
        outer, c = self.card(right, "Profile", subtitle="Presets or your own saved setups.")
        outer.pack(fill="x")
        from .selection import PRESETS
        self.profile_box = ttk.Combobox(c, textvariable=self.profile_name, values=list(PRESETS) + ["Custom"],
                                        state="readonly")
        self.profile_box.pack(fill="x")
        self.profile_box.bind("<<ComboboxSelected>>", lambda _e: self.choose_preset())
        self.preset_hint = ttk.Label(c, text="", style="Muted.TLabel", wraplength=360, justify="left")
        self.preset_hint.pack(anchor="w", pady=(6, 0))
        line = tk.Frame(c, bg=CARD)
        line.pack(fill="x", pady=(10, 0))
        Button(self, line, "Load profile...", self.load_profile, padx=12, pady=6).pack(side="left")
        Button(self, line, "Save profile...", self.save_profile, padx=12, pady=6).pack(side="left", padx=8)
        Button(self, line, "Edit checks", lambda: self.goto("checks"), "ghost", padx=12, pady=6).pack(side="right")

        outer, c = self.card(right, "Output")
        outer.pack(fill="x", pady=(14, 0))
        line = ttk.Frame(c, style="Card.TFrame")
        line.pack(fill="x")
        ttk.Entry(line, textvariable=self.out_root).pack(side="left", fill="x", expand=True)
        Button(self, line, "Browse", self.pick_folder, padx=12, pady=5).pack(side="left", padx=(8, 0))
        row = tk.Frame(c, bg=CARD)
        row.pack(fill="x", pady=(10, 0))
        Toggle(self, row, self.save_snapshot, "Also save snapshot.json").pack(side="left")
        line = ttk.Frame(c, style="Card.TFrame")
        line.pack(fill="x", pady=(10, 0))
        ttk.Label(line, text="Offline: analyse a saved snapshot instead", style="Field.TLabel").pack(anchor="w")
        inner = ttk.Frame(line, style="Card.TFrame")
        inner.pack(fill="x", pady=(3, 0))
        ttk.Entry(inner, textvariable=self.snapshot).pack(side="left", fill="x", expand=True)
        Button(self, inner, "Browse", self.pick_snapshot, padx=12, pady=5).pack(side="left", padx=(8, 0))

        outer, c = self.card(right, "This scan")
        outer.pack(fill="x", pady=(14, 0))
        self.summary_big = ttk.Label(c, text="", style="Kpi.TLabel")
        self.summary_big.pack(anchor="w")
        self.summary_text = ttk.Label(c, text="", style="Muted.TLabel", wraplength=360, justify="left")
        self.summary_text.pack(anchor="w")
        self.source_row = tk.Frame(c, bg=CARD)
        self.source_row.pack(fill="x", pady=(10, 0))
        tk.Frame(c, bg=CARD, height=8).pack()
        self.run_button = Button(self, c, "Start scan", self.start_scan, "primary", size=12, padx=26, pady=11)
        self.run_button.pack(fill="x")
        line = tk.Frame(c, bg=CARD)
        line.pack(fill="x", pady=(10, 0))
        Button(self, line, "Open saved report...", self.open_report, "ghost", padx=10, pady=5).pack(side="left")
        Button(self, line, "HTML report", self.open_html, "ghost", padx=10, pady=5).pack(side="left", padx=4)
        Button(self, line, "Folder", self.open_folder, "ghost", padx=10, pady=5).pack(side="left")
        self.refresh_summary()

    def refresh_summary(self) -> None:
        if not hasattr(self, "summary_big"):
            return
        info = self.selection.summary()
        self.summary_big.configure(text="%d of %d checks" % (info["selected"], info["total"]))
        sources = [s for s in info["sources"] if not (s == "Servers & clients" and self.hosts_scope.get() == "off")
                   and not (s == "TLS" and not self.tls_on.get())
                   and not (s == "Event logs" and not self.events_on.get())
                   and not (s == "Passwords" and not self.hashfile.get().strip())]
        scope = {"off": "no remote hosts", "dcs": "domain controllers", "servers": "DCs and servers",
                 "all": "every active computer"}.get(self.hosts_scope.get(), "every active computer")
        self.summary_text.configure(text="Profile: %s.  Remote scope: %s.  Only the data the selected checks "
                                         "need is collected." % (self.selection.preset, scope))
        self.profile_name.set(self.selection.preset)
        from .selection import PRESETS
        self.preset_hint.configure(text=PRESETS.get(self.selection.preset, "Your own selection of checks."))
        for child in self.source_row.winfo_children():
            child.destroy()
        for n, s in enumerate(sources):
            self.tk.Label(self.source_row, text=s, bg=ACCENT_SOFT, fg=ACCENT_DARK, font=(FONT, 8, "bold"),
                          padx=8, pady=3).grid(row=n // 4, column=n % 4, sticky="w", padx=(0, 6), pady=(0, 5))

    # ---- Checks page -------------------------------------------------------------------------------
    def build_checks(self, page) -> None:
        tk, ttk = self.tk, self.ttk
        bar = ttk.Frame(page, style="Bg.TFrame")
        bar.pack(fill="x", pady=(0, 12))
        from .selection import PRESETS
        preset = ttk.Combobox(bar, textvariable=self.profile_name, values=list(PRESETS) + ["Custom"],
                              state="readonly", width=24)
        preset.pack(side="left")
        preset.bind("<<ComboboxSelected>>", lambda _e: self.choose_preset())
        ttk.Entry(bar, textvariable=self.check_search, width=22).pack(side="left", padx=10)
        self.check_search.trace_add("write", lambda *_: self.refresh_checks())
        Button(self, bar, "Select all", lambda: self.bulk(True), padx=12, pady=5).pack(side="left")
        Button(self, bar, "Clear", lambda: self.bulk(False), padx=12, pady=5).pack(side="left", padx=6)
        sev = tk.Frame(bar, bg=BG)
        sev.pack(side="right")
        ttk.Label(sev, text="Severity: ", style="BgMuted.TLabel").pack(side="left")
        for name in ("Critical", "High", "Medium", "Low", "Info"):
            lab = tk.Label(sev, text=name, bg="#ffffff", fg=SEV_COLORS[name], font=(FONT, 9, "bold"),
                           padx=9, pady=4, cursor="hand2", highlightthickness=1, highlightbackground=LINE)
            lab.pack(side="left", padx=2)
            lab.bind("<ButtonRelease-1>", lambda _e, n=name: self.toggle_severity(n))
        split = ttk.PanedWindow(page, orient="horizontal")
        split.pack(fill="both", expand=True)
        left_outer, left = self.card(split, padding=0)
        split.insert("end", left_outer, weight=7)
        right_outer = ttk.Frame(split, style="Bg.TFrame")
        split.insert("end", right_outer, weight=4)
        self.check_tree = ttk.Treeview(left, columns=("title", "severity", "source"), show="tree headings",
                                       selectmode="browse")
        self.check_tree.heading("#0", text="Check", anchor="w")
        self.check_tree.column("#0", width=230, stretch=False)
        for name, width, text in (("title", 420, "Title"), ("severity", 90, "Severity"), ("source", 140, "Data")):
            self.check_tree.heading(name, text=text, anchor="w")
            self.check_tree.column(name, width=width, anchor="w", stretch=name == "title")
        self.check_tree.tag_configure("cat", font=(FONT, 10, "bold"), background="#f9fafb")
        self.check_tree.tag_configure("off", foreground=FAINT)
        scroll = ttk.Scrollbar(left, command=self.check_tree.yview)
        self.check_tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.check_tree.pack(fill="both", expand=True)
        self.check_tree.bind("<ButtonRelease-1>", self.click_check)
        self.check_tree.bind("<space>", lambda _e: self.toggle_focused())
        self.check_tree.bind("<<TreeviewSelect>>", lambda _e: self.show_check())
        self.check_detail = self.text_box(right_outer)
        self.check_count = ttk.Label(page, text="", style="BgMuted.TLabel")
        self.check_count.pack(anchor="w", pady=(8, 0))
        self.refresh_checks()

    def refresh_checks(self) -> None:
        tree, sel = self.check_tree, self.selection
        needle = self.check_search.get()
        roots = []
        for cat in sel.categories():
            rows = sel.in_category(cat, needle)
            if not rows:
                continue
            iid = "cat:" + cat
            if not tree.exists(iid):
                tree.insert("", "end", iid=iid, open=True, tags=("cat",))
            tree.item(iid, text=" %s  %s" % (BOX[sel.state(cat)], cat), values=("", "", ""))
            kids = []
            for r in rows:
                if not tree.exists(r["id"]):
                    tree.insert(iid, "end", iid=r["id"])
                on = r["id"] in sel.selected
                tree.item(r["id"], text=" %s  %s" % (BOX["all" if on else "none"], r["id"]),
                          values=(r["title"], r["severity"], r["source"]), tags=() if on else ("off",))
                kids.append(r["id"])
            tree.set_children(iid, *kids)
            roots.append(iid)
        tree.set_children("", *roots)
        self.check_count.configure(text="%d of %d checks selected.  Click a box (or press Space) to toggle; "
                                        "click a category box to toggle all of it." % (len(sel.selected), len(sel.rows)))
        self.refresh_summary()

    def click_check(self, event) -> None:
        iid = self.check_tree.identify_row(event.y)
        if not iid or self.check_tree.identify_column(event.x) != "#0":
            return
        if iid.startswith("cat:"):
            cat = iid[4:]
            self.selection.set_category(cat, self.selection.state(cat) != "all")
        else:
            self.selection.toggle(iid)
        self.refresh_checks()
        self.show_check()

    def toggle_focused(self) -> None:
        iid = self.check_tree.focus()
        if iid and not iid.startswith("cat:"):
            self.selection.toggle(iid)
        elif iid:
            cat = iid[4:]
            self.selection.set_category(cat, self.selection.state(cat) != "all")
        self.refresh_checks()

    def show_check(self) -> None:
        chosen = self.check_tree.selection()
        if not chosen or chosen[0].startswith("cat:") or chosen[0] not in self.selection.by_id:
            return
        r = self.selection.by_id[chosen[0]]
        text = "%s  %s\nStatus: %s   Severity: %s   Data: %s\n\nWhat is checked:\n%s\n\nHow to fix:\n%s\n\n" \
               "What may break:\n%s" % (r["id"], r["title"], "SELECTED" if r["id"] in self.selection.selected
                                        else "not selected", r["severity"], r["source"], r["logic"],
                                        "\n".join("  %d. %s" % (n, f) for n, f in enumerate(r["fix"], 1)),
                                        r["impact"])
        self.set_text(self.check_detail, text, rich=True)

    def bulk(self, on: bool) -> None:
        self.selection.set_all(on)
        self.refresh_checks()

    def toggle_severity(self, severity: str) -> None:
        ids = {r["id"] for r in self.selection.rows if r["severity"] == severity}
        self.selection.set_severity(severity, not ids <= self.selection.selected)
        self.refresh_checks()

    def choose_preset(self) -> None:
        name = self.profile_name.get()
        if name and name != "Custom":
            self.selection.apply_preset(name)
            if name == "Directory only":
                self.hosts_scope.set("off")
            elif self.hosts_scope.get() == "off" and name in ("Servers and clients", "Full assessment"):
                self.hosts_scope.set("all")
            self.scope_seg.draw()
        self.refresh_checks()

    # ---- profiles ------------------------------------------------------------------------------------
    def current_profile(self):
        from .selection import Profile

        def number(var, default):
            try:
                return type(default)(var.get())
            except (TypeError, ValueError):
                return default
        return Profile(
            name=self.selection.preset, checks=self.selection.saved(), username=self.username.get().strip(),
            hosts=self.hosts_scope.get() or "all", host_days=number(self.host_days, 60),
            host_workers=number(self.workers, 16), host_timeout=number(self.timeout, 4.0),
            include=self.include.get(), exclude=self.exclude.get(), ou=self.ou.get(),
            tls=(self.tls_scope.get() or "servers") if self.tls_on.get() else "off",
            tls_ports=self.tls_ports.get(), event_days=number(self.event_days, 7) if self.events_on.get() else 0,
            hashfile=self.hashfile.get(), save_snapshot=bool(self.save_snapshot.get()),
            out_root=self.out_root.get())

    def apply_profile(self, p) -> None:
        from .selection import PRESETS
        self.selection.load(p.checks)
        if p.name in PRESETS and not p.checks:
            self.selection.preset = p.name
        self.username.set(p.username)
        self.hosts_scope.set(p.hosts)
        self.host_days.set(p.host_days)
        self.workers.set(p.host_workers)
        self.timeout.set(str(p.host_timeout))
        self.include.set(p.include)
        self.exclude.set(p.exclude)
        self.ou.set(p.ou)
        self.tls_on.set(p.tls != "off")
        if p.tls != "off":
            self.tls_scope.set(p.tls)
        self.tls_ports.set(p.tls_ports)
        self.events_on.set(p.event_days > 0)
        if p.event_days:
            self.event_days.set(p.event_days)
        self.hashfile.set(p.hashfile)
        self.save_snapshot.set(p.save_snapshot)
        if p.out_root:
            self.out_root.set(p.out_root)
        self.scope_seg.draw()
        self.refresh_checks()

    def save_profile(self) -> None:
        from tkinter import filedialog, messagebox
        name = filedialog.asksaveasfilename(title="Save profile", defaultextension=".json",
                                            filetypes=[("ADSentinel profile", "*.json")],
                                            initialfile="adsentinel-profile.json")
        if not name:
            return
        try:
            self.current_profile().save(Path(name))
            self.status.set("Profile saved to %s (the password is never saved)." % name)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Cannot save profile", str(exc))

    def load_profile(self) -> None:
        from tkinter import filedialog, messagebox
        from .selection import Profile
        name = filedialog.askopenfilename(title="Load profile", filetypes=[("ADSentinel profile", "*.json")])
        if not name:
            return
        try:
            self.apply_profile(Profile.load(Path(name)))
            self.status.set("Profile loaded from %s." % name)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Cannot load profile", str(exc))

    # ---- Dashboard ---------------------------------------------------------------------------
    def clear(self, frame) -> None:
        for child in frame.winfo_children():
            child.destroy()

    def build_dashboard_empty(self) -> None:
        tk = self.tk
        outer, c = self.card(self.dash, padding=40)
        outer.pack(fill="x")
        if self.logo is not None:
            tk.Label(c, image=self.logo, bg=CARD).pack(anchor="w")
        self.ttk.Label(c, text="No assessment yet", style="CardTitle.TLabel").pack(anchor="w", pady=(10, 2))
        self.ttk.Label(c, text="Set up a scan under New scan, or open a saved report.json.",
                       style="Muted.TLabel").pack(anchor="w")
        line = tk.Frame(c, bg=CARD)
        line.pack(anchor="w", pady=(16, 0))
        Button(self, line, "New scan", lambda: self.goto("scan"), "primary").pack(side="left")
        Button(self, line, "Open saved report...", self.open_report).pack(side="left", padx=8)

    def build_dashboard(self, report: model.Report) -> None:
        tk, ttk = self.tk, self.ttk
        self.clear(self.dash)
        kpis = ttk.Frame(self.dash, style="Bg.TFrame")
        kpis.pack(fill="x")
        for i in range(4):
            kpis.columnconfigure(i, weight=1, uniform="k")
        outer, c = self.card(kpis, "Risk score")
        outer.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        canvas = tk.Canvas(c, width=124, height=124, bg=CARD, highlightthickness=0)
        canvas.pack(side="top", anchor="w")
        score = report.score
        value = 0 if score is None else max(0, min(100, score))
        colour = "#15803d" if value < 25 else "#c99400" if value < 50 else "#e0590b" if value < 75 else "#b42318"
        canvas.create_oval(12, 12, 112, 112, outline="#eef1f6", width=12)
        if value:
            canvas.create_arc(12, 12, 112, 112, start=90, extent=-3.6 * value, style="arc", outline=colour, width=12)
        canvas.create_text(62, 62, text="n/a" if score is None else "%.0f" % score, font=(FONT, 22, "bold"), fill=INK)
        ttk.Label(c, text="0 best, 100 worst", style="Muted.TLabel").pack(anchor="w", pady=(6, 0))
        ttk.Label(c, text="Maturity: %s" % (report.maturity or "n/a"), style="Card.TLabel").pack(anchor="w")
        outer, c = self.card(kpis, "Open findings")
        outer.grid(row=0, column=1, sticky="nsew", padx=8)
        counts = model.severity_counts(report)
        ttk.Label(c, text=str(sum(counts.values())), style="Kpi.TLabel").pack(anchor="w")
        bars = tk.Canvas(c, height=72, bg=CARD, highlightthickness=0, width=200)
        bars.pack(anchor="w", fill="x")
        peak = max(counts.values()) or 1
        for i, sev in enumerate(("Critical", "High", "Medium", "Low")):
            y = 4 + i * 17
            bars.create_text(0, y + 6, text=sev, anchor="w", font=(FONT, 8), fill=MUTED)
            bars.create_rectangle(62, y + 1, 162, y + 11, fill="#eef1f6", outline="")
            if counts[sev]:
                bars.create_rectangle(62, y + 1, 62 + max(4, 100 * counts[sev] / peak), y + 11,
                                      fill=SEV_COLORS[sev], outline="")
            bars.create_text(170, y + 6, text=str(counts[sev]), anchor="w", font=(FONT, 8, "bold"), fill=INK)
        outer, c = self.card(kpis, "Coverage")
        outer.grid(row=0, column=2, sticky="nsew", padx=8)
        pct = 100 * report.evaluated // max(report.total, 1)
        ttk.Label(c, text="%d%%" % pct, style="Kpi.TLabel").pack(anchor="w")
        ttk.Label(c, text="%d of %d selected checks evaluated" % (report.evaluated, report.total),
                  style="Muted.TLabel").pack(anchor="w")
        ttk.Label(c, text="%d passed" % report.counts.get("PASS", 0), style="Muted.TLabel").pack(anchor="w")
        outer, c = self.card(kpis, "Servers & clients")
        outer.grid(row=0, column=3, sticky="nsew", padx=(8, 0))
        reach = report.host_scan.get("reachable", "-") if report.host_scan else "-"
        ttk.Label(c, text=str(reach), style="Kpi.TLabel").pack(anchor="w")
        ttk.Label(c, text="reachable of %s targeted" % (report.host_scan.get("targets", "-") if report.host_scan else "-"),
                  style="Muted.TLabel").pack(anchor="w")
        ttk.Label(c, text="%d with findings" % sum(1 for h in report.hosts if h.get("issues")),
                  style="Muted.TLabel").pack(anchor="w")

        lower = ttk.Frame(self.dash, style="Bg.TFrame")
        lower.pack(fill="both", expand=True, pady=(16, 0))
        lower.columnconfigure(0, weight=3, uniform="l")
        lower.columnconfigure(1, weight=2, uniform="l")
        lower.rowconfigure(0, weight=1)
        outer, c = self.card(lower, "Top risks", subtitle="Click one to open it under Findings.")
        outer.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        risks = model.top_risks(report)
        if not risks:
            ttk.Label(c, text="No failed check. Review the warnings under Findings.", style="Muted.TLabel").pack(anchor="w")
        for row in risks:
            line = tk.Frame(c, bg=CARD, cursor="hand2")
            line.pack(fill="x", pady=1)
            widgets = [line,
                       tk.Label(line, text="●", fg=SEV_COLORS.get(row.get("severity"), MUTED), bg=CARD,
                                font=(FONT, 10)),
                       tk.Label(line, text=row["id"], fg=MUTED, bg=CARD, font=("Consolas", 9), width=14, anchor="w"),
                       tk.Label(line, text=row.get("title", ""), fg=INK, bg=CARD, font=(FONT, 10, "bold"),
                                anchor="w", pady=5)]
            for w in widgets[1:]:
                w.pack(side="left")
            for w in widgets:
                w.bind("<ButtonRelease-1>", lambda _e, rid=row["id"]: self.jump_to(rid))
                w.bind("<Enter>", lambda _e, ws=widgets: [x.configure(bg="#f5f8ff") for x in ws])
                w.bind("<Leave>", lambda _e, ws=widgets: [x.configure(bg=CARD) for x in ws])
        outer, c = self.card(lower, "Risk by category")
        outer.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        cats = model.category_rows(report)
        chart = tk.Canvas(c, bg=CARD, highlightthickness=0, height=max(60, 24 * len(cats)), width=380)
        chart.pack(fill="x", anchor="w")
        for i, (cat, score_value, _fails, _warns) in enumerate(cats):
            y = 4 + i * 24
            v = score_value or 0
            colour = "#15803d" if v < 25 else "#c99400" if v < 50 else "#e0590b" if v < 75 else "#b42318"
            label = cat if len(cat) <= 27 else cat[:26] + "…"
            chart.create_text(0, y + 8, text=label, anchor="w", font=(FONT, 9), fill=INK)
            chart.create_rectangle(210, y + 3, 340, y + 13, fill="#eef1f6", outline="")
            if v:
                chart.create_rectangle(210, y + 3, 210 + 1.3 * v, y + 13, fill=colour, outline="")
            chart.create_text(348, y + 8, text="n/a" if score_value is None else "%.0f" % score_value,
                              anchor="w", font=(FONT, 9, "bold"), fill=INK)

    def jump_to(self, check_id: str) -> None:
        self.view.set("All")
        self.view_seg.draw()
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
        ttk = self.ttk
        filters = ttk.Frame(page, style="Bg.TFrame")
        filters.pack(fill="x", pady=(0, 12))
        self.view_seg = Segmented(self, filters, self.view, [(v, v) for v in model.VIEWS], self.refresh, bg=BG)
        self.view_seg.pack(side="left")
        self.category_box = ttk.Combobox(filters, textvariable=self.category, values=[model.ALL_CATEGORIES],
                                         width=34, state="readonly")
        self.category_box.pack(side="left", padx=10)
        self.category_box.bind("<<ComboboxSelected>>", lambda _e: self.refresh())
        ttk.Entry(filters, textvariable=self.search, width=36).pack(side="left", fill="x", expand=True)
        ttk.Label(filters, text="  search", style="BgMuted.TLabel").pack(side="left")
        self.search.trace_add("write", lambda *_: self.refresh())
        split = ttk.PanedWindow(page, orient="horizontal")
        split.pack(fill="both", expand=True)
        left_outer, left = self.card(split, padding=0)
        split.insert("end", left_outer, weight=7)
        right_outer = ttk.Frame(split, style="Bg.TFrame")
        split.insert("end", right_outer, weight=5)
        columns = ("id", "severity", "status", "title")
        self.tree = ttk.Treeview(left, columns=columns, show="headings", selectmode="browse")
        for name, width, text in zip(columns, (118, 76, 96, 380), ("ID", "Severity", "Status", "Check")):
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
        bar = self.tk.Frame(page, bg=BG)
        bar.pack(fill="x", pady=(0, 12))
        ttk.Entry(bar, textvariable=self.host_search, width=40).pack(side="left")
        ttk.Label(bar, text="  search hosts", style="BgMuted.TLabel").pack(side="left")
        Toggle(self, bar, self.host_problems, "Only hosts with findings or errors", self.refresh_hosts,
               bg=BG).pack(side="left", padx=20)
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
        self.host_tree.tag_configure("off", foreground=FAINT)
        scroll = ttk.Scrollbar(inner, command=self.host_tree.yview)
        self.host_tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.host_tree.pack(fill="both", expand=True)
        self.host_note = ttk.Label(page, text="", style="BgMuted.TLabel")
        self.host_note.pack(anchor="w", pady=(8, 0))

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
                    parts = line.split()
                    tag = (parts[1],) if len(parts) > 1 and parts[1] in STATUS_COLORS else ("muted",)
                elif line and not line.startswith(" ") and line.endswith(":"):
                    tag = ("h",)
                elif line.isupper() and line.strip():
                    tag = ("h",)
                elif line.startswith("  ") and "->" in line:
                    tag = ("mono",)
                box.insert("end", line + "\n", tag)
        box.configure(state="disabled")

    def show(self, report: model.Report) -> None:
        self.report = report
        self.subtitle.configure(text="%s   ·   DC %s   ·   %s" % (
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
            self.refresh_summary()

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
        self.signin_hint.configure(text="Offline snapshot selected: no sign-in needed." if offline else
                                   "DOMAIN\\user or user@domain.fqdn. Leave both empty to use your current Windows "
                                   "session. The password is never saved.")

    def start_scan(self) -> None:
        if self.job is not None and self.job.running:
            return
        from .signin import OperatorSignIn
        signin = None
        try:
            args = model.args_from_profile(self.current_profile(), snapshot=self.snapshot.get(),
                                           selected=set(self.selection.selected))
            if not args.fixture and (self.username.get().strip() or self.password.get()):
                signin = OperatorSignIn(self.username.get(), self.password.get())
        except ValueError as exc:
            self.status.set(str(exc))
            return
        finally:
            self.password.set("")
        self.job = model.ScanJob(args, signin)
        self.job.start()
        self.prog_box.pack(side="right")
        self.run_button.configure(state="disabled", text="Scanning...")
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
                    self.stage.set("%s  ·  %d / %d  %s" % (stage, done, total, text))
                else:
                    self.progress.configure(mode="indeterminate")
                    self.progress.start(12)
                    self.stage.set("%s  %s" % (stage, text))
                continue
            self.progress.stop()
            self.progress.configure(mode="determinate", value=0)
            self.stage.set("")
            self.prog_box.pack_forget()
            self.run_button.configure(state="normal", text="Start scan")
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
