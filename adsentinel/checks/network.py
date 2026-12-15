"""TLS checks graded against BSI TR-02102-2 (raw ClientHello prober from adaudit)."""

from __future__ import annotations

from ..core import Severity
from ..snapshot import Snapshot
from .base import check, failed, not_evaluated, passed, warning

CAT = "TLS and network services"
BSI = "https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html"
LEGACY = {"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"}


def _tls(s: Snapshot):
    return [t for t in s.tls if t.get("tls")]


@check("ADS-NET-001", "Legacy TLS/SSL protocol versions enabled", CAT, Severity.HIGH,
       "Endpoints (LDAPS, GC/SSL, RDP, WinRM, HTTPS, ...) that still negotiate SSL 3.0, "
       "TLS 1.0 or TLS 1.1. Detected with hand-built handshakes, so versions the local "
       "OpenSSL refuses are still tested.",
       ["Disable SSL 3.0, TLS 1.0 and TLS 1.1 in SCHANNEL (Protocols registry keys or GPO)."],
       needs=("tls",), mitre=("T1557",), refs=(BSI,), sources=("TLS prober",),
       equivalent=("testssl.sh",), impact="Clients older than Windows 7 / Java 8 lose access.")
def net001(s: Snapshot):
    endpoints = _tls(s)
    if not endpoints:
        return not_evaluated("No TLS endpoint answered.")
    hits = [("%s:%d" % (t["host"], t["port"]), "%s: %s" % (t["service"], ", ".join(sorted(set(t["versions"]) & LEGACY))))
            for t in endpoints if set(t.get("versions", [])) & LEGACY]
    return failed("%d endpoint(s) allow legacy protocol versions." % len(hits), hits) if hits \
        else passed("Only TLS 1.2 / 1.3 are offered.")


@check("ADS-NET-002", "TLS configuration not BSI TR-02102-2 compliant", CAT, Severity.MEDIUM,
       "Endpoints offering cipher suites, key sizes or certificate signatures that BSI "
       "TR-02102-2 does not allow (for example RC4, 3DES, CBC without Encrypt-then-MAC, "
       "RSA key exchange, RSA keys under 3000 bit, SHA-1 signatures).",
       ["Restrict the SCHANNEL cipher suite order to ECDHE with AES-GCM; reissue weak certificates."],
       needs=("tls",), mitre=("T1557",), refs=(BSI,), sources=("TLS prober",),
       fp="BSI is stricter than most vendor baselines; 'compliant-legacy' items are allowed "
          "transitionally and are not counted.")
def net002(s: Snapshot):
    endpoints = _tls(s)
    if not endpoints:
        return not_evaluated("No TLS endpoint answered.")
    bad = [("%s:%d" % (t["host"], t["port"]), "; ".join(t.get("issues", [])[:6]))
           for t in endpoints if t.get("overall") == "non-compliant"]
    return warning("%d endpoint(s) are not BSI compliant." % len(bad), bad) if bad \
        else passed("All endpoints are BSI compliant.")
