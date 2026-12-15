"""Optional collection modules that run after the directory snapshot.

Each module either fills its datasets or records why it could not. A module the operator
did not select is listed in ``snapshot.skipped`` so its checks produce no finding at all
(instead of a misleading PASS or a NOT_EVALUATED that lowers coverage).
"""

from __future__ import annotations

import argparse
import socket
import sys
from collections.abc import Callable
from typing import Any

from .snapshot import Snapshot

Progress = Callable[[str, int, int, str], None]
TLS_PORTS = {"Domain controller": (636, 3269, 3389, 5986), "Server": (443, 3389, 5986, 8443),
             "Workstation": (3389,)}


def _noop(stage: str, done: int, total: int, text: str) -> None:
    pass


def skip(snap: Snapshot, *datasets: str) -> None:
    for name in datasets:
        if name not in snap.skipped:
            snap.skipped.append(name)


def run_hosts(snap: Snapshot, args: argparse.Namespace, signin, progress: Progress) -> None:
    if args.hosts == "off":
        skip(snap, "hosts", "ca config", "web enrollment")
        return
    from .hosts.collect import HostOptions, collect_hosts
    try:
        from .hosts.netauth import CurrentSession, NetworkLogon
        from .hosts.winapi import WindowsHostAPI
        api = WindowsHostAPI()
        identity = NetworkLogon(signin) if signin is not None else CurrentSession()
    except OSError as exc:
        for name in ("hosts", "ca config", "web enrollment"):
            snap.unavailable[name] = "Remote host module unavailable: %s" % exc
        return
    from .selection import host_readers
    readers = host_readers(getattr(args, "selected", None))
    options = HostOptions(scope=args.hosts, active_days=args.host_days, max_hosts=args.max_hosts,
                          workers=args.host_workers, timeout=args.host_timeout,
                          include=getattr(args, "include", "") or "", exclude=getattr(args, "exclude", "") or "",
                          ou=getattr(args, "ou", "") or "", **readers)
    try:
        collect_hosts(snap, api, identity, options,
                      lambda d, t, h: progress("Hosts", d, t, h))
    finally:
        identity.close()


def run_tls(snap: Snapshot, args: argparse.Namespace, progress: Progress) -> None:
    if args.tls == "off":
        skip(snap, "tls")
        return
    from .tls.scan import scan_targets
    wanted = {"dcs": {"Domain controller"}, "servers": {"Domain controller", "Server"},
              "all": {"Domain controller", "Server", "Workstation"}}[args.tls]
    if snap.hosts:
        targets = [(h["dns"], h["role"]) for h in snap.hosts if h.get("reachable") and h.get("role") in wanted]
    else:
        from .hosts.collect import role
        targets = [(c["dns"], role(c)) for c in snap.computers
                   if c.get("enabled") and c.get("dns") and role(c) in wanted]
    targets += [(ca["dns"], "Server") for ca in snap.pki.get("cas", []) if ca.get("dns")]
    from .selection import parse_ports
    override = parse_ports(getattr(args, "tls_ports", "") or "")
    by_ports: dict[tuple[int, ...], list[str]] = {}
    seen = set()
    for host, kind in targets:
        if host.lower() in seen:
            continue
        seen |= {host.lower()}
        by_ports.setdefault(override or TLS_PORTS.get(kind, (3389,)), []).append(host)
    out: list[dict[str, Any]] = []
    total = sum(len(h) * len(p) for p, h in by_ports.items())
    done = [0]

    def tick(d: int, t: int) -> None:
        progress("TLS", done[0] + d, total, "")

    for ports, hosts in by_ports.items():
        for r in scan_targets(hosts, list(ports), workers=args.host_workers, timeout=args.host_timeout,
                              progress=tick):
            if r.reachable:
                out.append({"host": r.host, "port": r.port, "service": r.service, "tls": r.tls,
                            "overall": r.overall, "issues": r.issues[:20],
                            "versions": list(r.probe.versions)})
        done[0] += len(hosts) * len(ports)
    snap.tls = out


def run_passwords(snap: Snapshot, args: argparse.Namespace) -> None:
    from .passwords.analyze import analyze
    if args.hashfile:
        from .passwords.sources import load_hash_file
        records, _warnings = load_hash_file(args.hashfile)
        result, source = analyze(records), "hash export"
    elif args.dsinternals:
        if not args.ifm_dir:
            snap.unavailable["passwords"] = "--dsinternals needs --ifm-dir (an IFM snapshot folder)."
            return
        from pathlib import Path
        from .passwords.acquire import create_ifm_snapshot, duplicate_groups_via_dsinternals
        ifm = Path(args.ifm_dir)
        db = ifm / "Active Directory" / "ntds.dit"
        if not db.exists():
            create_ifm_snapshot(str(ifm))
        result = duplicate_groups_via_dsinternals(str(db), str(ifm / "registry" / "SYSTEM"), args.dsinternals)
        source = "DSInternals"
    else:
        skip(snap, "passwords")
        return
    snap.passwords = {
        "groups": [{"label": g.label, "members": list(g.members), "empty": g.is_empty_password}
                   for g in result.shared_groups],
        "empty": sorted(set(result.empty_password_accounts)),
        "accounts": result.total_accounts, "source": source}


def run_events(snap: Snapshot, args: argparse.Namespace, is_dc: bool) -> None:
    if args.event_days <= 0:
        skip(snap, "events")
        return
    if sys.platform != "win32" or not is_dc:
        snap.unavailable["events"] = "Event logs are read on the domain controller itself; run the tool there."
        return
    from .events import collect
    snap.events = collect(args.event_days)


def run_all(snap: Snapshot, args: argparse.Namespace, signin, progress: Progress | None = None) -> None:
    progress = progress or _noop
    local = socket.gethostname().split(".")[0].lower()
    is_dc = any(c.get("is_dc") and c["sam"].rstrip("$").lower() == local for c in snap.computers)
    for name, fn in (("Hosts", lambda: run_hosts(snap, args, signin, progress)),
                     ("TLS", lambda: run_tls(snap, args, progress)),
                     ("Events", lambda: run_events(snap, args, is_dc)),
                     ("Passwords", lambda: run_passwords(snap, args))):
        progress(name, 0, 0, "")
        try:
            fn()
        except Exception as exc:                     # a module failure never stops the scan
            snap.unavailable[name.lower()] = "%s: %s" % (type(exc).__name__, exc)
