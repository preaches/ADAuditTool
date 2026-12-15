"""Command line interface: scan, list-checks, explain."""

from __future__ import annotations

import argparse
import json
import logging
import socket
import sys
import time
from collections.abc import Iterator
from pathlib import Path

from .checks import all_checks
from .core import Status
from .engine import ScanResult, run_checks
from .ldap_reader import DirectoryEntry, ReadOnlyLDAP, SearchQuery
from .diff import compare
from .remediation import build_script
from .report import to_html, to_json
from .snapshot import Collector, Snapshot
from .signin import OperatorSignIn

VERSION = "1.1.0"
FORBIDDEN_OUTPUT = ("sysvol", "netlogon", "ntds", "\\windows\\")
log = logging.getLogger("adsentinel")


class LoggedTransport:
    """Wraps a transport and records every query for SOC correlation."""

    def __init__(self, inner) -> None:
        self.inner = inner

    def pages(self, query: SearchQuery, *, page_size: int, timeout: float
              ) -> Iterator[tuple[DirectoryEntry, ...]]:
        total = 0
        log.info("LDAP search base=%r scope=%s filter=%s attrs=%s", query.base_dn, query.scope,
                 query.filter, ",".join(query.attributes))
        try:
            for page in self.inner.pages(query, page_size=page_size, timeout=timeout):
                total += len(page)
                yield page
        finally:
            log.info("LDAP search finished, %d entries", total)


def lower_priority() -> None:
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.argtypes = []
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        kernel.SetPriorityClass.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.SetPriorityClass.restype = wintypes.BOOL
        below_normal_priority_class = 0x4000
        if not kernel.SetPriorityClass(kernel.GetCurrentProcess(), below_normal_priority_class):
            raise ctypes.WinError(ctypes.get_last_error())


def check_output_dir(path: Path) -> Path:
    resolved = str(path.resolve()).lower()
    if any(bad in resolved + "\\" for bad in FORBIDDEN_OUTPUT):
        raise SystemExit("Refusing to write inside SYSVOL, NETLOGON, NTDS or Windows folders.")
    path.mkdir(parents=True, exist_ok=True)
    return path


def live_snapshot(args: argparse.Namespace, signin: OperatorSignIn | None = None,
                  progress=None) -> Snapshot:
    from .localhost import find_sysvol, read_registry, scan_audit_policies, scan_gpo_templates, scan_sysvol
    from .transport_wldap32 import WldapTransport

    if progress:
        progress("Directory", 0, 0, "Signing in and reading Active Directory")
    with WldapTransport(args.server, ldaps=args.ldaps, signin=signin) as transport:
        ldap = ReadOnlyLDAP(LoggedTransport(transport), page_size=args.page_size,
                            delay=args.delay)
        snap = Collector(ldap, args.server or socket.gethostname()).run()
    local = socket.gethostname().split(".")[0].lower()
    is_dc = any(c["is_dc"] and c["sam"].rstrip("$").lower() == local for c in snap.computers)
    if args.no_registry:
        snap.unavailable["registry"] = "Skipped by --no-registry"
    elif not is_dc:
        snap.unavailable["registry"] = ("This machine is not a domain controller; run the "
                                        "tool on the DC to evaluate DC hardening.")
    else:
        snap.registry, reason = read_registry()
        if reason:
            snap.unavailable["registry"] = reason
    root = Path(args.sysvol) if args.sysvol else find_sysvol()
    if args.no_sysvol:
        snap.unavailable["sysvol"] = "Skipped by --no-sysvol"
        snap.unavailable["gpo_templates"] = "Skipped by --no-sysvol"
        snap.unavailable["audit_policies"] = "Skipped by --no-sysvol"
    elif root is None or not root.is_dir():
        snap.unavailable["sysvol"] = "SYSVOL folder not found; run on a DC or pass --sysvol."
        snap.unavailable["gpo_templates"] = snap.unavailable["sysvol"]
        snap.unavailable["audit_policies"] = snap.unavailable["sysvol"]
    else:
        try:
            snap.sysvol = scan_sysvol(root)
            snap.gpo_templates = scan_gpo_templates(root)
            snap.audit_policies = scan_audit_policies(root)
        except OSError as exc:
            snap.unavailable["sysvol"] = repr(exc)
    from .modules import run_all
    run_all(snap, args, signin, progress)
    return snap


def apply_selection(args: argparse.Namespace) -> argparse.Namespace:
    """Resolve --profile / --preset / --checks / --skip into args.selected and switch off
    every collector that no selected check needs."""
    from .selection import Profile, match_ids, needed_sources, preset_ids
    profile = getattr(args, "profile", None)
    selected: set[str] | None = None
    if profile:
        loaded = Profile.load(Path(profile))
        for key, value in vars(loaded).items():
            if key in ("name", "checks", "username", "out_root"):
                continue
            if getattr(args, key, None) in (None, "", parser_default(key)):
                setattr(args, key, value)
        if loaded.checks:
            selected = set(loaded.checks)
    if getattr(args, "preset", None):
        selected = preset_ids(args.preset)
    if getattr(args, "checks", None):
        selected = match_ids(args.checks.split(","))
    if getattr(args, "skip", None):
        selected = (selected if selected is not None else {c.id for c in all_checks()}) - match_ids(args.skip.split(","))
    if selected is not None and not selected:
        raise ValueError("No check is selected.")
    args.selected = selected
    need = needed_sources(selected)
    if "hosts" not in need:
        args.hosts = "off"
    if "tls" not in need:
        args.tls = "off"
    if "events" not in need:
        args.event_days = 0
    if "passwords" not in need:
        args.hashfile = None
        args.dsinternals = None
    if "registry" not in need:
        args.no_registry = True
    if "sysvol" not in need:
        args.no_sysvol = True
    return args


_DEFAULTS: dict[str, object] = {}


def parser_default(key: str):
    return _DEFAULTS.get(key)


def cmd_scan(args: argparse.Namespace) -> int:
    signin = None
    try:
        apply_selection(args)
    except (ValueError, OSError) as exc:
        print("Invalid selection: %s" % exc, file=sys.stderr)
        return 3
    try:
        if args.username is not None:
            if args.fixture:
                raise ValueError("A saved snapshot needs no sign-in.")
            from getpass import GetPassWarning, getpass
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                signin = OperatorSignIn(args.username, getpass("Password for %s: " % args.username))
        lower_priority()
        result, out = scan_to_folder(args, signin=signin)
    except Exception as exc:
        print("Collection failed: %s" % exc, file=sys.stderr)
        return 3
    finally:
        if signin is not None:
            signin.clear()
    summarize(result, out)
    return exit_code(result)


def scan_to_folder(args: argparse.Namespace, *, signin: OperatorSignIn | None = None,
                   progress=None) -> tuple[ScanResult, Path]:
    """Collect, check and write all outputs. Shared by the command line and the window."""
    out = check_output_dir(Path(args.out or time.strftime("ADSentinel_%Y%m%d_%H%M%S")))
    handler = logging.FileHandler(out / "adsentinel.log", encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    try:
        log.info("ADSentinel %s started by %s", VERSION, socket.gethostname())
        if args.fixture:
            snap = Snapshot.from_json(json.loads(Path(args.fixture).read_text(encoding="utf-8")))
        else:
            snap = live_snapshot(args, signin, progress)
        if progress:
            progress("Analysis", 0, 0, "Running checks and writing reports")
        result = run_checks(snap, only=getattr(args, "selected", None))
        (out / "report.html").write_text(to_html(result), encoding="utf-8")
        (out / "report.json").write_text(to_json(result), encoding="utf-8")
        scripts = out / "remediation"
        for finding in result.findings:
            meta = result.metadata[finding.check_id]
            text = build_script(finding, meta.title, meta.impact_of_fix, time.strftime("%Y-%m-%d %H:%M"))
            if text:
                scripts.mkdir(exist_ok=True)
                (scripts / ("%s.ps1" % finding.check_id)).write_text(text, encoding="utf-8")
        if args.save_snapshot:
            (out / "snapshot.json").write_text(json.dumps(snap.to_json()), encoding="utf-8")
        return result, out
    finally:                     # release the file so the folder can be moved or deleted (Windows)
        log.removeHandler(handler)
        handler.close()


def exit_code(result: ScanResult) -> int:
    if result.coverage[0] == 0:
        return 3
    critical = any(f.status == Status.FAIL and result.metadata[f.check_id].risk_score >= 95
                   for f in result.findings)
    return 2 if critical else 1 if result.counts["FAIL"] else 0


def summarize(result: ScanResult, out: Path) -> None:
    done, total = result.coverage
    score = "n/a" if result.global_score is None else "%.0f" % result.global_score
    print("Risk score %s/100 | maturity: %s | evaluated %d of %d checks" % (
        score, result.maturity, done, total))
    print("FAIL %(FAIL)d  WARNING %(WARNING)d  PASS %(PASS)d  NOT_EVALUATED %(NOT_EVALUATED)d  "
          "ERROR %(ERROR)d" % result.counts)
    for reason in result.snapshot.unavailable.items():
        print("Not collected: %s - %s" % reason)
    print("Reports written to", out)


def cmd_diff(args: argparse.Namespace) -> int:
    text = compare(Path(args.old), Path(args.new))
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text)
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    from .ui import launch
    return launch(selftest=args.selftest)


def cmd_list(args: argparse.Namespace) -> int:
    from .selection import PRESETS, preset_ids, source_of
    if getattr(args, "presets", False):
        for name, text in PRESETS.items():
            print("%-26s %3d checks  %s" % (name, len(preset_ids(name)), text))
        return 0
    wanted = preset_ids(args.preset) if getattr(args, "preset", None) else None
    for c in all_checks():
        if wanted is not None and c.id not in wanted:
            continue
        m = c.metadata
        print("%-14s %-8s %-18s %-28s %s" % (m.id, m.severity.value, source_of(c), m.category[:28], m.title))
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    for c in all_checks():
        if c.id.lower() == args.check_id.lower():
            m = c.metadata
            print("%s  %s\nSeverity: %s  Maturity: %d  Category: %s\n\n%s\n\nFix:" % (
                m.id, m.title, m.severity.value, m.maturity_level, m.category, m.logic))
            for step in m.remediation_steps:
                print("  -", step)
            print("\nMay break:", m.impact_of_fix, "\nFalse positives:", m.false_positive_notes)
            print("Detection:", m.detection_guidance, "\nMITRE:", ", ".join(m.mitre_attack))
            return 0
    print("Unknown check id", file=sys.stderr)
    return 3


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="adsentinel", description="Read-only Active Directory security audit.")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="audit the domain (run on a domain controller)")
    s.add_argument("--username", help="DOMAIN\\user or user@domain; prompts privately for the password. "
                   "Used for LDAP and for every remote host (Kerberos). Default: current session")
    s.add_argument("--server", help="DC to query (default: any DC via the OS locator)")
    s.add_argument("--ldaps", action="store_true", help="use LDAPS (port 636)")
    s.add_argument("--out", help="output folder (default: ./ADSentinel_<timestamp>)")
    s.add_argument("--sysvol", help="SYSVOL path (default: %%SystemRoot%%\\SYSVOL\\sysvol)")
    s.add_argument("--no-registry", action="store_true")
    s.add_argument("--no-sysvol", action="store_true")
    s.add_argument("--page-size", type=int, default=500)
    s.add_argument("--delay", type=float, default=0.1, help="seconds between LDAP pages")
    s.add_argument("--fixture", help="scan a saved snapshot.json instead of a live domain")
    s.add_argument("--save-snapshot", action="store_true", help="also save snapshot.json")
    m = s.add_argument_group("remote hosts (run on the DC, reach servers and clients)")
    m.add_argument("--hosts", choices=("off", "dcs", "servers", "all"), default="all",
                   help="which computers to audit remotely (default: all)")
    m.add_argument("--host-days", type=int, default=60, help="only computers active in the last N days")
    m.add_argument("--max-hosts", type=int, default=5000)
    m.add_argument("--host-workers", type=int, default=16, help="parallel connections")
    m.add_argument("--host-timeout", type=float, default=4.0, help="seconds per connection")
    m.add_argument("--tls", choices=("off", "dcs", "servers", "all"), default="servers",
                   help="TLS/BSI grading of DC, server (and client) endpoints (default: servers)")
    m.add_argument("--event-days", type=int, default=7,
                   help="hardening readiness from this DC's event logs; 0 turns it off")
    m.add_argument("--include", default="", help="only hosts matching these patterns, e.g. 'srv*,*.prod.corp'")
    m.add_argument("--exclude", default="", help="skip hosts matching these patterns")
    m.add_argument("--ou", default="", help="only computers whose DN contains this, e.g. 'OU=Servers'")
    m.add_argument("--tls-ports", default="", help="TLS ports for every host, e.g. '443,636,3389'")
    sel = s.add_argument_group("check selection (default: all checks)")
    sel.add_argument("--preset", help="run a preset; see: list-checks --presets")
    sel.add_argument("--checks", help="comma-separated ids, globs or categories, e.g. 'ADS-KRB-*,ADS-ACL-005'")
    sel.add_argument("--skip", help="checks to leave out (ids, globs or categories)")
    sel.add_argument("--profile", help="load a profile saved from the window (JSON)")
    pw = s.add_argument_group("shared-password analysis (names only, optional)")
    pw.add_argument("--hashfile", help="NT hash export (secretsdump/pwdump/DSInternals/user:hash)")
    pw.add_argument("--dsinternals", help="DSInternals module folder (runs Test-PasswordQuality)")
    pw.add_argument("--ifm-dir", help="IFM snapshot folder for --dsinternals (created if empty)")
    s.set_defaults(func=cmd_scan)
    d = sub.add_parser("diff", help="compare two report.json files")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--out", help="also write the comparison to this file")
    d.set_defaults(func=cmd_diff)
    lc = sub.add_parser("list-checks", help="list checks (optionally of one preset)")
    lc.add_argument("--preset", help="only the checks of this preset")
    lc.add_argument("--presets", action="store_true", help="list the presets")
    lc.set_defaults(func=cmd_list)
    u = sub.add_parser("ui", help="open the window")
    u.add_argument("--selftest", action="store_true", help="build the window, close it, exit")
    u.set_defaults(func=cmd_ui)
    e = sub.add_parser("explain")
    e.add_argument("check_id")
    e.set_defaults(func=cmd_explain)
    _DEFAULTS.update({a.dest: a.default for a in s._actions})
    args = p.parse_args(argv)
    return args.func(args)
