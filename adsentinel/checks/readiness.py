"""Hardening readiness: who still uses the weak protocols you want to switch off."""

from __future__ import annotations

from ..core import Severity
from ..snapshot import Snapshot
from .base import check, failed, not_evaluated, passed, warning

CAT = "Hardening readiness"
NEEDS = ("events",)


def _missing(s: Snapshot, key: str):
    if key in s.events.get("errors", {}):
        return not_evaluated("Could not read the log: %s" % s.events["errors"][key])
    if key not in s.events:
        return not_evaluated("Event data was not collected.")
    return None


@check("ADS-READY-001", "Clients using unsigned or clear-text LDAP binds", CAT, Severity.HIGH,
       "From events 2889 (per client) and 2887 (daily count) on this DC in the look-back "
       "window. Clear-text simple binds send passwords readable on the wire: FAIL. Unsigned "
       "SASL binds only: WARNING. These are exactly the clients that break when LDAP signing "
       "(ADS-DC-005) is enforced. If only 2887 appears, set 'LDAP Interface Events' "
       "diagnostics to 2 for a day to get the client list.",
       ["Fix each listed client (enable signing, use LDAPS or SASL), then enforce signing."],
       needs=NEEDS, mitre=("T1557", "T1040"),
       refs=("https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server",),
       sources=("Event log: Directory Service 2887/2889",),
       fp="Only this DC's log is read; run on every DC for full coverage.")
def ready001(s: Snapshot):
    if (r := _missing(s, "ldap")):
        return r
    ldap = s.events["ldap"]
    rows = [(c["client"], "%s as %s (%d)" % (c["kind"], c["account"] or "?", c["count"]))
            for c in ldap["clients"]]
    if any(c["kind"].startswith("simple") for c in ldap["clients"]) or ldap["daily_simple"]:
        return failed("Clear-text simple binds seen (%d in daily summaries)." % ldap["daily_simple"], rows)
    if rows or ldap["daily_unsigned"]:
        return warning("%d unsigned SASL bind(s) seen in daily summaries." % ldap["daily_unsigned"], rows)
    return passed("No unsigned or clear-text LDAP bind in the last %d days." % s.events.get("days", 7))


@check("ADS-READY-002", "NTLMv1 authentications observed", CAT, Severity.HIGH,
       "Successful logons (4624) on this DC with LmPackageName 'NTLM V1' in the look-back "
       "window. NTLMv1 responses can be cracked to the NT hash. The listed sources break "
       "when LmCompatibilityLevel 5 is enforced.",
       ["Reconfigure or replace each listed source, then set LmCompatibilityLevel to 5."],
       needs=NEEDS, mitre=("T1557.001",),
       refs=("https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level",),
       sources=("Event log: Security 4624",),
       fp="Requires 'Audit Logon' success auditing; only this DC's log is read.")
def ready002(s: Snapshot):
    if (r := _missing(s, "ntlmv1")):
        return r
    rows = [(x["source"] or "?", "%s (%d)" % (x["account"], x["count"])) for x in s.events["ntlmv1"]]
    return failed("%d NTLMv1 source/account pair(s)." % len(rows), rows) if rows \
        else passed("No NTLMv1 logon in the last %d days." % s.events.get("days", 7))


@check("ADS-READY-003", "Kerberos tickets issued with RC4", CAT, Severity.MEDIUM,
       "TGTs (4768) and service tickets (4769) on this DC with encryption type 0x17/0x18 "
       "(RC4). RC4 tickets are what Kerberoasting cracks fastest, and these are the accounts "
       "and clients to fix before RC4 is removed from the domain.",
       ["Set msDS-SupportedEncryptionTypes to AES on the listed service accounts and reset "
        "their passwords; update or replace clients that only request RC4."],
       needs=NEEDS, mitre=("T1558.003",),
       refs=("https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos",),
       sources=("Event log: Security 4768/4769",),
       fp="Requires Kerberos ticket auditing; only this DC's log is read.")
def ready003(s: Snapshot):
    if (r := _missing(s, "rc4")):
        return r
    rows = [(x["account"] or "?", "service %s from %s, etype %s (%d)" % (x["service"] or "?", x["client"] or "?",
                                                                         x["etype"], x["count"]))
            for x in s.events["rc4"]]
    return warning("%d RC4 ticket pattern(s) observed." % len(rows), rows) if rows \
        else passed("No RC4 ticket in the last %d days." % s.events.get("days", 7))
