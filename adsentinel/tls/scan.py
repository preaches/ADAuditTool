"""Scan many hosts/ports and grade each against BSI TR-02102-2 (2026-01)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from . import ciphers as BSI
from .prober import HostProbe, probe

# port -> (service label, starttls preamble or None)
DEFAULT_PORTS: dict[int, tuple[str, str | None]] = {
    443:  ("HTTPS", None),
    636:  ("LDAPS", None),
    3269: ("LDAP GC/SSL", None),
    5986: ("WinRM HTTPS", None),
    3389: ("RDP", "rdp"),
    8443: ("HTTPS-alt", None),
    9389: ("AD Web Services", None),
    5061: ("SIP-TLS", None),
    989:  ("FTPS-data", None),
    990:  ("FTPS", None),
    465:  ("SMTPS", None),
    993:  ("IMAPS", None),
    995:  ("POP3S", None),
}


@dataclass
class SuiteVerdict:
    version: str
    suite: str
    verdict: str
    reason: str


@dataclass
class HostTLSResult:
    host: str
    port: int
    service: str
    probe: HostProbe
    overall: str = BSI.UNKNOWN
    issues: list[str] = field(default_factory=list)
    suite_verdicts: list[SuiteVerdict] = field(default_factory=list)

    @property
    def reachable(self) -> bool:
        return self.probe.reachable

    @property
    def tls(self) -> bool:
        return self.probe.tls


def classify_host(p: HostProbe, service: str) -> HostTLSResult:
    res = HostTLSResult(host=p.host, port=p.port, service=service, probe=p)
    if not p.reachable:
        res.overall = BSI.UNKNOWN
        res.issues.append(p.error or "unreachable")
        return res
    if not p.tls:
        res.overall = BSI.UNKNOWN
        res.issues.append(p.error or "no TLS on this port")
        return res

    overall = BSI.COMPLIANT

    # protocol versions
    for v in p.versions:
        vv, reason = BSI.classify_version(v)
        if vv == BSI.NON_COMPLIANT:
            res.issues.append(f"protocol {v} enabled — {reason}")
        overall = BSI.worst(overall, vv)

    # cipher suites per version
    for version, suites in p.suites.items():
        for suite in suites:
            vv, reason = BSI.classify_suite(suite, etm=p.encrypt_then_mac)
            res.suite_verdicts.append(SuiteVerdict(version, suite, vv, reason))
            if vv == BSI.NON_COMPLIANT:
                res.issues.append(f"{version}: {suite} — {reason}")
            overall = BSI.worst(overall, vv)

    # certificate key strength
    if p.cert and p.cert.key_bits:
        kv, reason = BSI.key_verdict(p.cert.key_algo, p.cert.key_bits)
        if kv == BSI.NON_COMPLIANT:
            res.issues.append(f"certificate key {reason}")
        overall = BSI.worst(overall, kv)
    if p.cert and p.cert.sig_algo and "sha1" in p.cert.sig_algo.lower():
        res.issues.append(f"certificate signed with {p.cert.sig_algo} (SHA-1)")
        overall = BSI.worst(overall, BSI.NON_COMPLIANT)

    # must offer at least one BSI-compliant suite somewhere
    if not any(sv.verdict == BSI.COMPLIANT for sv in res.suite_verdicts):
        res.issues.append("no BSI-compliant cipher suite offered")
        overall = BSI.worst(overall, BSI.NON_COMPLIANT)

    res.overall = overall
    return res


def scan_targets(hosts: list[str], ports: list[int] | None = None,
                 workers: int = 40, timeout: float = 6.0,
                 progress=None) -> list[HostTLSResult]:
    ports = ports or [443, 636, 3269, 5986, 3389]
    jobs: list[tuple[str, int, str, str | None]] = []
    for h in hosts:
        for port in ports:
            label, starttls = DEFAULT_PORTS.get(port, (f"port-{port}", None))
            jobs.append((h, port, label, starttls))

    results: list[HostTLSResult] = []
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(probe, h, port, starttls, timeout): (h, port, label)
            for (h, port, label, starttls) in jobs
        }
        for fut in as_completed(futs):
            h, port, label = futs[fut]
            try:
                p = fut.result()
            except Exception as exc:  # noqa: BLE001
                p = HostProbe(host=h, port=port, error=str(exc))
            results.append(classify_host(p, label))
            done += 1
            if progress:
                progress(done, len(jobs))
    # keep only ports that were at least reachable to cut noise, but retain
    # any with findings
    results.sort(key=lambda r: (r.host, r.port))
    return results
