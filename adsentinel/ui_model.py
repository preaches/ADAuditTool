"""Everything the window does that is not drawing: loading reports, filtering, formatting and
running a scan in the background. No tkinter here, so it is fully testable."""

from __future__ import annotations

import argparse
import json
import queue
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .signin import OperatorSignIn

STATUS_RANK = {"FAIL": 0, "WARNING": 1, "ERROR": 2, "NOT_EVALUATED": 3, "PASS": 4}
SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
VIEWS = {
    "Problems": {"FAIL", "WARNING"},
    "Not evaluated": {"NOT_EVALUATED", "ERROR"},
    "Passed": {"PASS"},
    "All": None,
}
ALL_CATEGORIES = "All categories"
MAX_OBJECTS_SHOWN = 200


@dataclass
class Report:
    server: str = ""
    score: float | None = None
    maturity: str = ""
    evaluated: int = 0
    total: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    unavailable: dict[str, str] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    folder: Path | None = None
    domain: str = ""
    generated: str = ""
    hosts: list[dict[str, Any]] = field(default_factory=list)
    host_scan: dict[str, Any] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    category_scores: dict[str, Any] = field(default_factory=dict)


def parse_report(data: dict[str, Any], folder: Path | None = None) -> Report:
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("This is not an ADSentinel report.json file.")
    coverage = data.get("coverage") or {}
    return Report(
        server=str(data.get("server") or ""), score=data.get("score"),
        maturity=str(data.get("maturity") or ""),
        evaluated=int(coverage.get("evaluated", 0)), total=int(coverage.get("total", 0)),
        counts=dict(data.get("counts") or {}), unavailable=dict(data.get("unavailable") or {}),
        findings=[f for f in data["findings"] if isinstance(f, dict) and "id" in f],
        folder=folder, domain=str(data.get("domain") or ""), generated=str(data.get("generated") or ""),
        hosts=[h for h in data.get("hosts") or [] if isinstance(h, dict)],
        host_scan=dict(data.get("host_scan") or {}), skipped=list(data.get("skipped") or []),
        category_scores=dict(data.get("category_scores") or {}))


def load_report(path: Path) -> Report:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError("Cannot read %s: %s" % (Path(path).name, exc)) from exc
    return parse_report(data, Path(path).parent)


def report_from_result(result: Any, folder: Path | None = None) -> Report:
    from .report import to_json
    return parse_report(json.loads(to_json(result)), folder)


def categories(report: Report) -> list[str]:
    return [ALL_CATEGORIES] + sorted({f.get("category", "") for f in report.findings} - {""})


def visible(report: Report, view: str = "Problems", category: str = ALL_CATEGORIES,
            search: str = "") -> list[dict[str, Any]]:
    allowed = VIEWS.get(view)
    needle = search.strip().lower()
    rows = []
    for row in report.findings:
        if allowed is not None and row.get("status") not in allowed:
            continue
        if category != ALL_CATEGORIES and row.get("category") != category:
            continue
        if needle and needle not in (row["id"] + " " + row.get("title", "")).lower():
            continue
        rows.append(row)
    rows.sort(key=lambda r: (STATUS_RANK.get(r.get("status"), 9),
                             SEVERITY_RANK.get(r.get("severity"), 9), r["id"]))
    return rows


def summary_cards(report: Report) -> list[tuple[str, str]]:
    counts = report.counts
    score = "n/a" if report.score is None else "%.0f / 100" % report.score
    return [("Risk score", score), ("Maturity", report.maturity or "n/a"),
            ("Coverage", "%d / %d checks" % (report.evaluated, report.total)),
            ("Failed", str(counts.get("FAIL", 0))), ("Warnings", str(counts.get("WARNING", 0))),
            ("Passed", str(counts.get("PASS", 0))),
            ("Not evaluated", str(counts.get("NOT_EVALUATED", 0) + counts.get("ERROR", 0)))]


def domain_name(report: Report) -> str:
    return report.domain.replace("DC=", "").replace("dc=", "").replace(",", ".") or report.server or "-"


def severity_counts(report: Report) -> dict[str, int]:
    out = {k: 0 for k in SEVERITY_RANK}
    for f in report.findings:
        if f.get("status") in ("FAIL", "WARNING") and f.get("severity") in out:
            out[f["severity"]] += 1
    return out


def top_risks(report: Report, limit: int = 8) -> list[dict[str, Any]]:
    rows = [f for f in report.findings if f.get("status") == "FAIL"]
    rows.sort(key=lambda r: (SEVERITY_RANK.get(r.get("severity"), 9), r["id"]))
    return rows[:limit]


def category_rows(report: Report) -> list[tuple[str, float | None, int, int]]:
    stats: dict[str, list[int]] = {}
    for f in report.findings:
        st = stats.setdefault(f.get("category", ""), [0, 0])
        if f.get("status") == "FAIL":
            st[0] += 1
        elif f.get("status") == "WARNING":
            st[1] += 1
    rows = [(cat, report.category_scores.get(cat), st[0], st[1]) for cat, st in stats.items() if cat]
    return sorted(rows, key=lambda r: (-(r[1] if r[1] is not None else -1), r[0]))


def host_view(report: Report, search: str = "", problems_only: bool = False) -> list[dict[str, Any]]:
    needle = search.strip().lower()
    rows = []
    for h in report.hosts:
        if problems_only and not h.get("issues") and h.get("reachable"):
            continue
        text = " ".join(str(h.get(k, "")) for k in ("host", "role", "os", "errors")) + " ".join(h.get("issues", []))
        if needle and needle not in text.lower():
            continue
        rows.append(h)
    rows.sort(key=lambda h: (-len(h.get("issues", [])), not h.get("reachable"), h.get("host", "")))
    return rows


def yes_no(value: Any) -> str:
    return "-" if value is None else "yes" if value else "no"


def attack_paths_text(report: Report) -> str:
    finding = next((f for f in report.findings if f["id"] == "ADS-PATH-001"), None)
    if finding is None:
        return "Attack path analysis was not part of this report."
    if finding.get("status") == "PASS":
        return "No path to Tier 0 was found in the collected data.\n\n" + finding.get("explanation", "")
    cut = [a for a in finding.get("affected", []) if a.get("id") == "Choke point"]
    paths = [a for a in finding.get("affected", []) if a.get("id") != "Choke point"]
    lines = [finding.get("explanation", ""), "", "FIX THESE CHOKE POINTS FIRST (they remove every path below):"]
    lines += ["  %d. %s" % (n, a.get("location", "")) for n, a in enumerate(cut, 1)]
    lines += ["", "SHORTEST PATH PER PRINCIPAL:"]
    lines += ["  %s\n      %s" % (a.get("id", ""), a.get("location", "")) for a in paths]
    return "\n".join(lines)


def not_collected_text(report: Report) -> str:
    if not report.unavailable:
        return "Everything was collected."
    return "\n\n".join("%s\n    %s" % (key, reason) for key, reason in report.unavailable.items())


def detail(row: dict[str, Any], folder: Path | None = None) -> str:
    lines = ["%s  %s" % (row["id"], row.get("title", "")),
             "Status: %s    Severity: %s    Category: %s" % (
                 row.get("status", "?"), row.get("severity", "?"), row.get("category", "?")),
             "", row.get("explanation", "")]
    affected = row.get("affected") or []
    if affected:
        lines += ["", "Affected objects (%d):" % len(affected)]
        lines += ["  - %s   %s" % (a.get("id", ""), a.get("location", ""))
                  for a in affected[:MAX_OBJECTS_SHOWN]]
        if len(affected) > MAX_OBJECTS_SHOWN:
            lines.append("  ... and %d more (see report.json)" % (len(affected) - MAX_OBJECTS_SHOWN))
    steps = row.get("remediation") or []
    if steps:
        lines += ["", "How to fix:"] + ["  %d. %s" % (n, step) for n, step in enumerate(steps, 1)]
    meta = _metadata(row["id"])
    if meta is not None:
        lines += ["", "What this check does:", "  " + meta.logic,
                  "", "What may break when you fix it:", "  " + meta.impact_of_fix]
        if meta.false_positive_notes:
            lines += ["", "False positives:", "  " + meta.false_positive_notes]
        if meta.detection_guidance:
            lines += ["", "How to detect abuse:", "  " + meta.detection_guidance]
        if meta.references:
            lines += ["", "References:"] + ["  " + r for r in meta.references]
    mitre = row.get("mitre") or []
    if mitre:
        lines += ["", "MITRE ATT&CK: " + ", ".join(mitre)]
    if folder is not None:
        script = Path(folder) / "remediation" / ("%s.ps1" % row["id"])
        if script.is_file():
            lines += ["", "Fix script (dry run unless started with -Apply; review it first):",
                      "  " + str(script)]
    return "\n".join(lines)


def _metadata(check_id: str):
    from .checks import all_checks
    for check in all_checks():
        if check.metadata.id == check_id:
            return check.metadata
    return None


def build_scan_args(*, server: str = "", ldaps: bool = False, no_registry: bool = False,
                    no_sysvol: bool = False, snapshot: str = "", out_root: str = "",
                    save_snapshot: bool = False, hosts: str = "all", host_days: int = 60,
                    tls: str = "servers", event_days: int = 7, hashfile: str = "",
                    workers: int = 16) -> argparse.Namespace:
    """Kept for scripts and tests; the window uses args_from_profile."""
    from .selection import Profile
    profile = Profile(hosts=hosts, host_days=host_days, tls=tls, event_days=event_days,
                      hashfile=hashfile, host_workers=workers, save_snapshot=save_snapshot,
                      out_root=out_root)
    args = args_from_profile(profile, snapshot=snapshot)
    args.server, args.ldaps = server.strip() or None, ldaps
    args.no_registry, args.no_sysvol = args.no_registry or no_registry, args.no_sysvol or no_sysvol
    return args


def args_from_profile(profile, snapshot: str = "", selected: set[str] | None = None) -> argparse.Namespace:
    """The same options the command line has, so window and CLI behave identically."""
    from .cli import apply_selection
    profile.validate()
    out = Path(profile.out_root or ".") / time.strftime("ADSentinel_%Y%m%d_%H%M%S")
    args = argparse.Namespace(
        server=None, ldaps=False, out=str(out), sysvol=None, no_registry=False, no_sysvol=False,
        page_size=profile.page_size, delay=profile.delay, fixture=snapshot.strip() or None,
        save_snapshot=profile.save_snapshot, hosts=profile.hosts, host_days=int(profile.host_days),
        max_hosts=int(profile.max_hosts), host_workers=int(profile.host_workers),
        host_timeout=float(profile.host_timeout), include=profile.include, exclude=profile.exclude,
        ou=profile.ou, tls=profile.tls, tls_ports=profile.tls_ports, event_days=int(profile.event_days),
        hashfile=profile.hashfile.strip() or None, dsinternals=None, ifm_dir=None,
        profile=None, preset=None, checks=None, skip=None)
    apply_selection(args)
    if selected is not None:
        if not selected:
            raise ValueError("Select at least one check on the Checks page.")
        args.checks = None
        args.selected = set(selected)
        from .selection import needed_sources
        need = needed_sources(args.selected)
        for key, attr, off in (("hosts", "hosts", "off"), ("tls", "tls", "off"), ("events", "event_days", 0),
                               ("passwords", "hashfile", None)):
            if key not in need:
                setattr(args, attr, off)
        args.no_registry = args.no_registry or "registry" not in need
        args.no_sysvol = args.no_sysvol or "sysvol" not in need
    return args


class CheckSelection:
    """State of the check picker: which checks are ticked, grouped by category."""

    def __init__(self) -> None:
        from .selection import all_checks, source_of
        self.rows: list[dict[str, Any]] = []
        for c in all_checks():
            m = c.metadata
            self.rows.append({"id": m.id, "title": m.title, "category": m.category,
                              "severity": m.severity.value, "source": source_of(c),
                              "logic": m.logic, "fix": list(m.remediation_steps),
                              "impact": m.impact_of_fix})
        self.by_id = {r["id"]: r for r in self.rows}
        self.selected: set[str] = set(self.by_id)
        self.preset = "Full assessment"

    def categories(self) -> list[str]:
        return sorted({r["category"] for r in self.rows})

    def in_category(self, category: str, search: str = "") -> list[dict[str, Any]]:
        needle = search.strip().lower()
        rows = [r for r in self.rows if r["category"] == category and (
            not needle or needle in (r["id"] + " " + r["title"] + " " + r["source"]).lower())]
        return sorted(rows, key=lambda r: (SEVERITY_RANK.get(r["severity"], 9), r["id"]))

    def state(self, category: str) -> str:
        ids = {r["id"] for r in self.rows if r["category"] == category}
        chosen = len(ids & self.selected)
        return "all" if chosen == len(ids) else "none" if not chosen else "some"

    def toggle(self, check_id: str) -> None:
        self.selected ^= {check_id}
        self.preset = "Custom"

    def set_category(self, category: str, on: bool) -> None:
        ids = {r["id"] for r in self.rows if r["category"] == category}
        self.selected = self.selected | ids if on else self.selected - ids
        self.preset = "Custom"

    def set_all(self, on: bool) -> None:
        self.selected = set(self.by_id) if on else set()
        self.preset = "Full assessment" if on else "Custom"

    def set_severity(self, severity: str, on: bool) -> None:
        ids = {r["id"] for r in self.rows if r["severity"] == severity}
        self.selected = self.selected | ids if on else self.selected - ids
        self.preset = "Custom"

    def apply_preset(self, name: str) -> None:
        from .selection import preset_ids
        self.selected = preset_ids(name)
        self.preset = name

    def load(self, ids: list[str]) -> None:
        self.selected = set(ids) & set(self.by_id) if ids else set(self.by_id)
        self.preset = "Custom" if ids else "Full assessment"

    def saved(self) -> list[str]:
        return [] if self.selected == set(self.by_id) else sorted(self.selected)

    def summary(self) -> dict[str, Any]:
        from .selection import SOURCES, needed_sources
        need = needed_sources(self.selected)
        sources = ["Directory"] + [SOURCES[k][0] for k in SOURCES if k in need]
        return {"selected": len(self.selected), "total": len(self.rows), "sources": sources,
                "hosts": "hosts" in need}


class ScanJob:
    """Runs one scan off the window thread. poll() returns ('done', Report) or ('error', text)."""

    def __init__(self, args: argparse.Namespace, signin: OperatorSignIn | None = None) -> None:
        self.args = args
        self.signin = signin
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.thread: threading.Thread | None = None

    def progress(self, stage: str, done: int, total: int, text: str) -> None:
        self.events.put(("progress", (stage, done, total, text)))

    def run(self) -> None:
        from .cli import lower_priority, scan_to_folder
        try:
            lower_priority()
            result, out = scan_to_folder(self.args, signin=self.signin, progress=self.progress)
            self.events.put(("done", report_from_result(result, out)))
        except Exception as exc:                       # shown in the window, never a traceback
            self.events.put(("error", "%s: %s" % (type(exc).__name__, exc)))
        finally:
            self._clear_signin()

    def _clear_signin(self) -> None:
        if self.signin is not None:
            self.signin.clear()
            self.signin = None

    def start(self) -> None:
        try:
            self.thread = threading.Thread(target=self.run, name="scan", daemon=True)
            self.thread.start()
        except RuntimeError as exc:
            self._clear_signin()
            self.events.put(("error", str(exc)))

    @property
    def running(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    def poll(self) -> tuple[str, Any] | None:
        try:
            return self.events.get_nowait()
        except queue.Empty:
            return None


def compare_reports(old: Path, new: Path) -> str:
    from .diff import compare
    return compare(Path(old), Path(new))
