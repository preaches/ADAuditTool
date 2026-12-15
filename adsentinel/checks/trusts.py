"""Trust relationship checks. trustAttributes bits per MS-ADTS 6.1.6.7.9."""

from __future__ import annotations

from ..core import Severity
from ..snapshot import Snapshot
from .base import check, failed, passed, warning

CAT = "Trusts"
QUARANTINED, FOREST, CROSS_ORG, WITHIN_FOREST, EXTERNAL = 0x4, 0x8, 0x10, 0x20, 0x40
RC4, ENABLE_TGT_DELEGATION = 0x80, 0x800
MS_TRUST = "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e9a2d23c-c31e-4a6f-88a0-6646fdb51a3c"


def _t(t: dict) -> tuple[str, str]:
    return (t["partner"], "type=%d direction=%d attributes=0x%x" % (
        t["type"], t["direction"], t["attributes"]))


@check("ADS-TRUST-001", "External trust without SID filtering", CAT, Severity.HIGH,
       "External (non-forest, non-intra-forest) trusts, or forest trusts treated as external, "
       "without the quarantine bit (0x4). SIDs injected through sIDHistory could grant "
       "privileges across the trust. Direction is not evaluated.",
       ["Enable SID filtering: netdom trust <trusting> /domain:<trusted> /quarantine:Yes."],
       needs=("trusts",), mitre=("T1134.005",), refs=(MS_TRUST,),
       sources=("LDAP:trustAttributes",),
       equivalent=("PingCastle:T-SIDFiltering",),
       impact="Legitimate migrated accounts relying on SID history will lose access.")
def trust001(s: Snapshot):
    hits = [t for t in s.trusts if t["type"] == 2 and not t["attributes"] & (FOREST | WITHIN_FOREST)
            and not t["attributes"] & QUARANTINED]
    hits += [t for t in s.trusts if t["attributes"] & EXTERNAL and not t["attributes"] & QUARANTINED]
    return failed("%d trust(s) lack SID filtering." % len(hits), [_t(t) for t in hits]) \
        if hits else passed("No external trust without SID filtering.")


@check("ADS-TRUST-002", "TGT delegation enabled across a trust", CAT, Severity.HIGH,
       "trustAttributes has the ENABLE_TGT_DELEGATION bit (0x800), allowing unconstrained "
       "delegation tickets to cross the trust.",
       ["Disable TGT delegation: netdom trust ... /EnableTgtDelegation:No."],
       needs=("trusts",), mitre=("T1558",), refs=(MS_TRUST,),
       sources=("LDAP:trustAttributes",),
       equivalent=("PingCastle:T-TGTDelegation", "ANSSI:vuln3_trusts_tgt_deleg"))
def trust002(s: Snapshot):
    hits = [t for t in s.trusts if t["attributes"] & ENABLE_TGT_DELEGATION]
    return failed("%d trust(s) allow TGT delegation." % len(hits), [_t(t) for t in hits]) \
        if hits else passed("No trust enables TGT delegation.")


@check("ADS-TRUST-003", "Trust forced to RC4 encryption", CAT, Severity.MEDIUM,
       "trustAttributes has USES_RC4_ENCRYPTION (0x80).",
       ["Configure the trust to use AES (set msDS-SupportedEncryptionTypes on the trust object)."],
       needs=("trusts",), refs=(MS_TRUST,), sources=("LDAP:trustAttributes",))
def trust003(s: Snapshot):
    hits = [t for t in s.trusts if t["attributes"] & RC4]
    return warning("%d trust(s) use RC4." % len(hits), [_t(t) for t in hits]) \
        if hits else passed("No trust is forced to RC4.")


@check("ADS-TRUST-004", "Cross-organization trust without selective authentication", CAT,
       Severity.LOW,
       "External and forest trusts without the selective authentication bit (0x10). With "
       "forest-wide authentication every trusted user can authenticate to every server.",
       ["Enable selective authentication and grant 'Allowed to authenticate' per resource."],
       needs=("trusts",), refs=(MS_TRUST,), sources=("LDAP:trustAttributes",),
       fp="Trusts between parts of one organization often use forest-wide authentication.",
       impact="Users lose access until 'Allowed to authenticate' is granted on resources.")
def trust004(s: Snapshot):
    hits = [t for t in s.trusts if not t["attributes"] & WITHIN_FOREST
            and not t["attributes"] & CROSS_ORG]
    return warning("%d trust(s) use forest-wide authentication." % len(hits), [_t(t) for t in hits]) \
        if hits else passed("All cross-boundary trusts use selective authentication.")
