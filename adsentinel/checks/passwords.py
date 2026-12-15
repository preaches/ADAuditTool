"""Shared-password analysis (names only; no hash ever reaches the snapshot or a report)."""

from __future__ import annotations

from ..core import Severity
from ..snapshot import TIER0_GROUPS, Snapshot
from .base import check, failed, not_evaluated, passed

CAT = "Password hygiene"
REF = "https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Test-PasswordQuality.md"
NEEDS = ("passwords",)


def _groups(s: Snapshot):
    return s.passwords.get("groups", [])


@check("ADS-PWD-001", "Accounts that share a password", CAT, Severity.HIGH,
       "Groups of accounts whose NT hashes are identical, i.e. the same password. Compromise "
       "of one gives pass-the-hash access to all. Source: an operator-supplied hash export or "
       "DSInternals Test-PasswordQuality; only account names are kept.",
       ["Have each owner set a unique password; replace service-account reuse with gMSA."],
       needs=NEEDS, mitre=("T1550.002", "T1110.004"), refs=(REF,), sources=("Hash export / DSInternals",),
       equivalent=("DSInternals:DuplicatePasswordGroups",))
def pwd001(s: Snapshot):
    if not s.passwords:
        return not_evaluated("No password data was supplied.")
    groups = [g for g in _groups(s) if not g.get("empty")]
    rows = [(g["label"], "%d accounts: %s" % (len(g["members"]), ", ".join(g["members"][:20])))
            for g in groups]
    return failed("%d group(s) of accounts share a password." % len(rows), rows) if rows \
        else passed("Every password is unique.")


@check("ADS-PWD-002", "Accounts with an empty password", CAT, Severity.CRITICAL,
       "Accounts whose NT hash is the hash of the empty string.",
       ["Set a password or disable the account; clear PASSWD_NOTREQD (ADS-ACC-001)."],
       needs=NEEDS, mitre=("T1078",), refs=(REF,), sources=("Hash export / DSInternals",))
def pwd002(s: Snapshot):
    if not s.passwords:
        return not_evaluated("No password data was supplied.")
    rows = [(n, "empty password") for n in s.passwords.get("empty", [])]
    return failed("%d account(s) have an empty password." % len(rows), rows) if rows \
        else passed("No empty password.")


@check("ADS-PWD-003", "Tier 0 account shares its password with a lower-tier account", CAT,
       Severity.CRITICAL,
       "A shared-password group contains both a Tier 0 account and a non-Tier 0 account. The "
       "lower-tier account (often used on workstations) exposes the Tier 0 password.",
       ["Reset the Tier 0 account password immediately and to a value never used elsewhere."],
       needs=NEEDS, mitre=("T1550.002",), refs=(REF,), sources=("Hash export / DSInternals",))
def pwd003(s: Snapshot):
    if not s.passwords:
        return not_evaluated("No password data was supplied.")
    tier0 = {m["sam"].lower() for n in TIER0_GROUPS for m in s.groups.get(n, {}).get("members", [])}
    rows = []
    for g in _groups(s):
        members = [m.lower() for m in g["members"]]
        privileged = [m for m in g["members"] if m.lower() in tier0]
        if privileged and len(privileged) < len(members):
            rows.append((g["label"], "Tier 0: %s; shared with %d other account(s)" % (
                ", ".join(privileged), len(members) - len(privileged))))
    return failed("%d Tier 0 password(s) are reused." % len(rows), rows) if rows \
        else passed("No Tier 0 password is shared with lower tiers.")
