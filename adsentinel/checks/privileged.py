"""Privileged group membership checks."""

from __future__ import annotations

from ..core import Severity
from ..snapshot import Snapshot
from .base import age_days, check, failed, not_evaluated, obj, passed, warning

CAT = "Privileged access"
MS_PRIV = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory"
OPERATORS = ("Account Operators", "Server Operators", "Print Operators", "Backup Operators")


def _members(s: Snapshot, name: str):
    group = s.groups.get(name)
    return None if not group or not group.get("exists") else group["members"]


@check("ADS-PRIV-001", "Number of Domain Admins", CAT, Severity.MEDIUM,
       "Enabled user members of Domain Admins (nested). More than 5 is a WARNING; "
       "fewer privileged accounts shrink the attack surface.",
       ["Remove standing membership; use just-in-time elevation where possible."],
       needs=("groups",), refs=(MS_PRIV,), sources=("LDAP:memberOf",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       fp="Larger domains may legitimately need more administrators.")
def priv001(s: Snapshot):
    members = _members(s, "Domain Admins")
    if members is None:
        return not_evaluated("Domain Admins was not found.")
    users = [m for m in members if not m["is_computer"] and m["enabled"]]
    if len(users) > 5:
        return warning("%d enabled Domain Admins." % len(users), [obj(u) for u in users])
    return passed("%d enabled Domain Admins." % len(users))


@check("ADS-PRIV-002", "Schema Admins and Enterprise Admins membership", CAT, Severity.MEDIUM,
       "Schema Admins should be empty outside schema changes. Enterprise Admins should hold "
       "only the forest root Administrator in normal operation.",
       ["Empty Schema Admins; add members only for a change window.",
        "Remove day-to-day accounts from Enterprise Admins."],
       needs=("groups",), refs=(MS_PRIV,), sources=("LDAP:memberOf",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def priv002(s: Snapshot):
    schema = _members(s, "Schema Admins")
    ent = _members(s, "Enterprise Admins")
    if schema is None and ent is None:
        return not_evaluated("Neither group exists in this domain.")
    schema = schema or []
    extra = [m for m in (ent or []) if not m["sid"].endswith("-500")]
    hits = [*schema, *extra]
    return warning("%d unexpected member(s) in Schema/Enterprise Admins." % len(hits),
                   [obj(h) for h in hits]) if hits else passed("Both groups are as expected.")


@check("ADS-PRIV-003", "Operator groups are not empty", CAT, Severity.MEDIUM,
       "Account, Server, Print and Backup Operators grant rights that lead to domain "
       "compromise (for example logon on DCs, backup of NTDS). They should be empty.",
       ["Remove members and grant narrowly scoped delegated rights instead."],
       needs=("groups",), mitre=("T1078.002",), refs=(MS_PRIV,), sources=("LDAP:memberOf",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def priv003(s: Snapshot):
    hits = []
    for name in OPERATORS:
        hits += [(m["sam"], "%s: %s" % (name, m["dn"])) for m in (_members(s, name) or [])]
    return warning("%d member(s) in operator groups." % len(hits), hits) if hits \
        else passed("Operator groups are empty.")


@check("ADS-PRIV-004", "Computer accounts in privileged groups", CAT, Severity.HIGH,
       "Non-DC computer accounts that are members of Tier 0 groups.",
       ["Remove them. Compromise of that machine would give domain control."],
       needs=("groups",), mitre=("T1078.002",), refs=(MS_PRIV,), sources=("LDAP:memberOf",))
def priv004(s: Snapshot):
    hits = []
    for name, group in s.groups.items():
        if name in ("Protected Users", "Cert Publishers"):  # CA servers belong in Cert Publishers
            continue
        for m in group.get("members", []):
            if m["is_computer"] and not m["uac"] & 0x2000:
                hits.append((m["sam"], "%s: %s" % (name, m["dn"])))
    return failed("%d computer(s) in privileged groups." % len(hits), hits) if hits \
        else passed("No computers in privileged groups.")


@check("ADS-PRIV-005", "Disabled or stale accounts in privileged groups", CAT, Severity.MEDIUM,
       "Disabled users, or enabled users inactive for 90+ days, that remain Tier 0 members. "
       "The built-in Administrator (RID 500) is ignored: disabling it is a hardened state.",
       ["Remove them from privileged groups."],
       needs=("groups",), refs=(MS_PRIV,), sources=("LDAP:lastLogonTimestamp",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def priv005(s: Snapshot):
    hits, seen = [], set()
    for name, group in s.groups.items():
        if name == "Protected Users":
            continue
        for m in group.get("members", []):
            if m["is_computer"] or m["dn"] in seen or m["sid"].endswith("-500"):
                continue
            days = age_days(s, m["last_logon"])
            if not m["enabled"] or days is None or days > 90:
                seen |= {m["dn"]}
                hits.append((m["sam"], "%s: %s" % (name, m["dn"])))
    return warning("%d unused privileged account(s)." % len(hits), hits) if hits \
        else passed("Privileged accounts are active.")
