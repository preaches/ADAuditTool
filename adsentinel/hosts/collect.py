"""Remote host collection: run on the DC, reach every server and client.

Targets come from the directory (enabled computer objects with a DNS name that logged on
recently). Every host is contacted by FQDN with the operator's credentials, so Windows picks
Kerberos. All operations are reads; see winapi.py and smbproto.py.

Per host the module records SMB signing/SMBv1, share permissions, members of the local
Administrators group, logged-on users, hardening registry values, services that run as
domain accounts, and whether the Print Spooler and WebClient pipes are exposed. For hosts
that run an AD CS CA it also reads the CA configuration (ESC6/7/11/16) and probes web
enrollment (ESC8).
"""

from __future__ import annotations

import http.client
import logging
import socket
import ssl
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

from . import smbproto
from .shares import exposure

LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
SERVICES = r"SYSTEM\CurrentControlSet\Services"
CERTSVC = r"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration"
HOST_REGISTRY: tuple[tuple[str, str], ...] = (
    (LSA, "LmCompatibilityLevel"), (LSA, "RunAsPPL"), (LSA, "LsaCfgFlags"), (LSA, "NoLMHash"),
    (r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"),
    (SERVICES + r"\LanmanServer\Parameters", "RequireSecuritySignature"),
    (SERVICES + r"\LanmanServer\Parameters", "SMB1"),
    (SERVICES + r"\LanmanWorkstation\Parameters", "RequireSecuritySignature"),
    (SERVICES + r"\Spooler", "Start"), (SERVICES + r"\WebClient", "Start"),
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "LocalAccountTokenFilterPolicy"),
    (r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated"),
    (r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"),
    (r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"),
    (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast"),
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild"),
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR"),
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion"),
)
BUILTIN_SERVICE_ACCOUNTS = ("localsystem", "nt authority\\", "nt service\\", ".\\", "")
WIN32_SERVICE = 0x10 | 0x20


@dataclass
class HostOptions:
    scope: str = "all"              # all | servers | dcs
    active_days: int = 60
    max_hosts: int = 5000
    workers: int = 16
    timeout: float = 4.0
    shares: bool = True
    admins: bool = True
    sessions: bool = True
    registry: bool = True
    services: bool = True
    pipes: bool = True
    adcs: bool = True
    include: str = ""
    exclude: str = ""
    ou: str = ""


def role(computer: dict[str, Any]) -> str:
    if computer.get("is_dc"):
        return "Domain controller"
    return "Server" if "server" in (computer.get("os") or "").lower() else "Workstation"


def select_targets(snap, options: HostOptions) -> list[dict[str, Any]]:
    from ..selection import host_matches
    out = []
    for c in snap.computers:
        if not c.get("enabled") or not c.get("dns"):
            continue
        if not host_matches(c, options.include, options.exclude, options.ou):
            continue
        last = c.get("last_logon")
        if not c.get("is_dc") and (last is None or (snap.collected_at - last) / 86400 > options.active_days):
            continue
        kind = role(c)
        if options.scope == "dcs" and kind != "Domain controller":
            continue
        if options.scope == "servers" and kind == "Workstation":
            continue
        out.append(c)
    out.sort(key=lambda c: ({"Domain controller": 0, "Server": 1}.get(role(c), 2), c["dns"].lower()))
    return out[:options.max_hosts]


def tcp_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def collect_host(api, computer: dict[str, Any], options: HostOptions, domain_sid: str,
                 ca_names: dict[str, str]) -> dict[str, Any]:
    host = computer["dns"]
    rec: dict[str, Any] = {
        "name": computer["sam"].rstrip("$"), "dns": host, "os": computer.get("os", ""),
        "role": role(computer), "is_dc": bool(computer.get("is_dc")),
        "unconstrained": bool(computer.get("uac", 0) & 0x80000) and not computer.get("is_dc"),
        "reachable": False, "errors": {}, "smb": {}, "shares": None, "local_admins": None,
        "sessions": None, "registry": None, "services": None, "pipes": {}, "ca": None,
    }
    started = time.time()
    if not tcp_open(host, 445, options.timeout):
        rec["errors"]["network"] = "TCP 445 not reachable (offline, firewall or name not resolvable)"
        rec["duration"] = round(time.time() - started, 2)
        return rec
    rec["reachable"] = True
    probe = smbproto.probe(host, timeout=options.timeout)
    rec["smb"] = {"signing_required": probe.signing_required, "signing_enabled": probe.signing_enabled,
                  "dialect": probe.dialect, "smb1": probe.smb1}
    if probe.error:
        rec["errors"]["smb"] = probe.error

    def guarded(name: str, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except Exception as exc:                     # one failing reader never stops the host
            rec["errors"][name] = "%s: %s" % (type(exc).__name__, exc)
            return None

    if options.shares:
        raw = guarded("shares", lambda: api.shares(host))
        if raw is not None:
            rec["shares"] = [{
                "name": s["name"], "type": s["type"], "path": s.get("path", ""),
                "acl_read": s.get("sd") is not None,
                "exposure": exposure(s, domain_sid)} for s in raw]
    if options.admins:
        rec["local_admins"] = guarded("local_admins", lambda: api.local_admins(host))
    if options.sessions:
        rec["sessions"] = guarded("sessions", lambda: api.sessions(host))
    if options.registry:
        got = guarded("registry", lambda: api.registry(host, list(HOST_REGISTRY))[0])
        rec["registry"] = got
    if options.services and (rec["registry"] is not None or not options.registry):
        rec["services"] = guarded("services", lambda: _services(api, host))
    if options.pipes:
        rec["pipes"] = {"spoolss": guarded("pipe spoolss", lambda: api.pipe_exists(host, "spoolss")),
                        "webclient": guarded("pipe webclient",
                                             lambda: api.pipe_exists(host, "DAV RPC SERVICE"))}
    if options.adcs and host.lower() in ca_names:
        rec["ca"] = guarded("ca", lambda: _ca_config(api, host, ca_names[host.lower()]))
        rec["web_enrollment"] = guarded("web enrollment", lambda: web_enrollment(host, options.timeout))
    rec["duration"] = round(time.time() - started, 2)
    return rec


def _services(api, host: str) -> list[dict[str, Any]]:
    names = api.registry(host, [], [SERVICES])[1].get(SERVICES, [])
    wanted = []
    for name in names[:1500]:
        key = SERVICES + "\\" + name
        wanted += [(key, "ObjectName"), (key, "Type"), (key, "Start")]
    values = api.registry(host, wanted)[0] if wanted else {}
    out = []
    for name in names[:1500]:
        key = SERVICES + "\\" + name
        account = values.get(key + "|ObjectName")
        kind = values.get(key + "|Type") or 0
        if not isinstance(account, str) or not isinstance(kind, int) or not kind & WIN32_SERVICE:
            continue
        low = account.lower()
        if low == "localsystem" or low.startswith(("nt authority\\", "nt service\\", ".\\")):
            continue
        out.append({"service": name, "account": account, "start": values.get(key + "|Start")})
    return out


def _ca_config(api, host: str, ca_cn: str) -> dict[str, Any]:
    root = api.registry(host, [(CERTSVC, "Active")], [CERTSVC])
    active = root[0].get(CERTSVC + "|Active") or ca_cn
    base = CERTSVC + "\\" + active
    policy_root = base + r"\PolicyModules"
    first = api.registry(host, [(base, "InterfaceFlags"), (base, "Security"),
                                (policy_root, "Active")])[0]
    module = first.get(policy_root + "|Active") or "CertificateAuthority_MicrosoftDefault.Policy"
    module_key = policy_root + "\\" + module
    second = api.registry(host, [(module_key, "EditFlags"), (module_key, "DisableExtensionList")])[0]
    return {"host": host, "ca": active,
            "interface_flags": first.get(base + "|InterfaceFlags"),
            "security": first.get(base + "|Security"),
            "edit_flags": second.get(module_key + "|EditFlags"),
            "disabled_extensions": second.get(module_key + "|DisableExtensionList") or []}


def web_enrollment(host: str, timeout: float) -> list[dict[str, Any]]:
    """ESC8 probe: an unauthenticated GET to /certsrv/. A 401 offering NTLM or Negotiate on
    plain HTTP is a relay target. HTTPS is recorded too (EPA cannot be seen from outside)."""
    out = []
    for scheme in ("http", "https"):
        try:
            if scheme == "http":
                conn = http.client.HTTPConnection(host, 80, timeout=timeout)
            else:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE       # probe only; no credentials are sent
                conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=context)
            conn.request("GET", "/certsrv/", headers={"User-Agent": "ADSentinel"})
            resp = conn.getresponse()
            auth = [v for k, v in resp.getheaders() if k.lower() == "www-authenticate"]
            conn.close()
            out.append({"scheme": scheme, "status": resp.status,
                        "ntlm": any("ntlm" in a.lower() or "negotiate" in a.lower() for a in auth)})
        except (OSError, http.client.HTTPException):
            continue
    return out


def collect_hosts(snap, api, identity, options: HostOptions,
                  progress: Callable[[int, int, str], None] | None = None) -> None:
    """Fill snap.hosts, snap.host_scan, snap.ca_config and snap.web_enrollment."""
    targets = select_targets(snap, options)
    ca_names = {ca["dns"].lower(): ca["cn"] for ca in snap.pki.get("cas", []) if ca.get("dns")}
    started = time.time()
    results: list[dict[str, Any]] = []

    def work(computer):
        with identity.impersonate():
            return collect_host(api, computer, options, snap.domain_sid, ca_names)

    with ThreadPoolExecutor(max_workers=max(1, min(options.workers, 64))) as pool:
        futures = {pool.submit(work, c): c for c in targets}
        for done, future in enumerate(as_completed(futures), 1):
            computer = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:
                results.append({"name": computer["sam"].rstrip("$"), "dns": computer["dns"],
                                "role": role(computer), "reachable": False,
                                "errors": {"host": "%s: %s" % (type(exc).__name__, exc)}})
            last = results[-1]
            logging.getLogger("adsentinel").info(
                "Host %s: reachable=%s errors=%s", computer["dns"], last.get("reachable"),
                ",".join(sorted(last.get("errors", {}))) or "none")
            if progress:
                progress(done, len(targets), computer["dns"])
    results.sort(key=lambda r: r["dns"].lower())
    snap.hosts = results
    snap.ca_config = [r["ca"] for r in results if r.get("ca")]
    snap.web_enrollment = [dict(w, host=r["dns"]) for r in results for w in (r.get("web_enrollment") or [])]
    snap.host_scan = {"identity": identity.display, "targets": len(targets),
                      "reachable": sum(1 for r in results if r.get("reachable")),
                      "seconds": round(time.time() - started, 1), "scope": options.scope,
                      "active_days": options.active_days,
                      "filters": {k: v for k, v in (("include", options.include), ("exclude", options.exclude),
                                                    ("ou", options.ou)) if v}}
    if ca_names and not snap.ca_config:
        snap.unavailable["ca config"] = ("CA registry could not be read (RemoteRegistry service "
                                         "stopped, access denied or CA host not in scope).")
    if ca_names and not any(r.get("web_enrollment") is not None for r in results):
        snap.unavailable.setdefault("web enrollment", "No CA host was reachable for the ESC8 probe.")
