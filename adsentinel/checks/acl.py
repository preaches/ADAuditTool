"""Security descriptor checks: DCSync rights, dangerous ACEs, object owners."""

from __future__ import annotations

from ..core import Severity
from ..sd import (
    DS_CONTROL_ACCESS, DS_REPLICATION_GET_CHANGES, DS_REPLICATION_GET_CHANGES_ALL,
    DS_REPLICATION_GET_CHANGES_FILTERED, DS_SELF, DS_WRITE_PROP, GENERIC_ALL, GENERIC_WRITE,
    SELF_MEMBERSHIP_OR_MEMBER, WRITE_DAC, WRITE_OWNER, Ace,
)
from ..snapshot import Snapshot
from .base import check, failed, not_evaluated, passed, warning

CAT = "ACL and delegation"
FULL_CONTROL = 0x000F01FF
MS_ACL = "https://learn.microsoft.com/en-us/windows/win32/adschema/control-access-rights"
SPECOPS = "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/1522b774-6464-41a3-87a5-1e5633c3fbbb"
SID_NAMES = {
    "S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-7": "Anonymous Logon",
    "S-1-5-18": "SYSTEM", "S-1-5-32-544": "Administrators", "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-3-0": "CREATOR OWNER", "S-1-5-10": "SELF", "S-1-5-32-554": "Pre-Windows 2000 Compatible Access",
    "S-1-5-32-548": "Account Operators",
}


def sid_names(s: Snapshot) -> dict[str, str]:
    names = dict(SID_NAMES)
    for rec in [*s.users, *s.computers]:
        names[rec["sid"]] = rec["sam"]
    for name, group in s.groups.items():
        names.setdefault(group["sid"], name)
    return names


def trusted_sids(s: Snapshot) -> set[str]:
    d = s.domain_sid
    base = {"S-1-5-18", "S-1-5-32-544", "S-1-5-9", "S-1-3-0", "S-1-5-10"}
    return base | {d + "-512", d + "-519"} if d else base


def dangerous_rights(ace: Ace) -> list[str]:
    rights: list[str] = []
    mask, typed = ace.mask, ace.object_type is not None
    if mask & GENERIC_ALL or (mask & FULL_CONTROL) == FULL_CONTROL and not typed:
        rights.append("GenericAll")
    if mask & WRITE_DAC:
        rights.append("WriteDacl")
    if mask & WRITE_OWNER:
        rights.append("WriteOwner")
    if mask & GENERIC_WRITE or (mask & DS_WRITE_PROP and not typed):
        rights.append("GenericWrite")
    if mask & DS_CONTROL_ACCESS and not typed:
        rights.append("AllExtendedRights")
    if ace.object_type == SELF_MEMBERSHIP_OR_MEMBER and mask & (DS_WRITE_PROP | DS_SELF):
        rights.append("WriteMembers")
    return rights


def _live_allows(sd) -> list[Ace]:
    return [a for a in sd.aces if a.is_allow and a.applies_to_object]


@check("ADS-ACL-001", "Principals with DCSync rights", CAT, Severity.CRITICAL,
       "Principals outside the expected set that hold both 'Replicating Directory Changes' "
       "and 'Replicating Directory Changes All' on the domain root (directly, or through "
       "all-extended-rights / full control). FAIL if both, WARNING if only one. Parsed from "
       "the domain root DACL; nothing is replicated.",
       ["Remove the replication rights from the listed principals.",
        "For Entra Connect sync accounts keep the rights but treat the server as Tier 0."],
       needs=("security descriptors",), mitre=("T1003.006",), refs=(MS_ACL,),
       sources=("LDAP:nTSecurityDescriptor",),
       equivalent=("PingCastle:NEEDS_VERIFICATION", "BloodHound:DCSync edge"),
       detect="Event 4662 with the replication GUIDs from non-DC accounts; 4929/4928.",
       fp="MSOL_* / AAD_* accounts and some backup or migration tools legitimately hold the rights.")
def acl001(s: Snapshot):
    sd = s.sds.get("Domain root")
    if sd is None:
        return not_evaluated("Domain root security descriptor was not readable.")
    expected = trusted_sids(s) | ({s.domain_sid + "-516", s.domain_sid + "-498"} if s.domain_sid else set())
    held: dict[str, set[str]] = {}
    for ace in _live_allows(sd):
        if not ace.mask & DS_CONTROL_ACCESS and not ace.mask & GENERIC_ALL:
            continue
        if ace.object_type is None:
            got = {"changes", "all", "filtered"}
        elif ace.object_type == DS_REPLICATION_GET_CHANGES:
            got = {"changes"}
        elif ace.object_type == DS_REPLICATION_GET_CHANGES_ALL:
            got = {"all"}
        elif ace.object_type == DS_REPLICATION_GET_CHANGES_FILTERED:
            got = {"filtered"}
        else:
            continue
        held.setdefault(ace.sid, set()).update(got)
    names = sid_names(s)
    full = [(names.get(sid, sid), sid) for sid, g in held.items()
            if {"changes", "all"} <= g and sid not in expected]
    partial = [(names.get(sid, sid), sid) for sid, g in held.items()
               if sid not in expected and not {"changes", "all"} <= g and "all" in g]
    if full:
        return failed("%d principal(s) have replication allow entries. Verify effective access separately." % len(full), full)
    if partial:
        return warning("%d principal(s) hold part of the DCSync rights." % len(partial), partial)
    return passed("Only expected principals hold replication rights.")


@check("ADS-ACL-002", "Dangerous rights on sensitive objects", CAT, Severity.HIGH,
       "Allow ACEs granting GenericAll, WriteDacl, WriteOwner, GenericWrite, AllExtendedRights "
       "or write-members on the domain root, AdminSDHolder, the Domain Controllers OU or "
       "Tier 0 groups, to principals other than SYSTEM, Administrators, Domain Admins, "
       "Enterprise Admins and Enterprise DCs. Deny ACEs and effective rights through group "
       "nesting are not computed.",
       ["Remove the ACE. Check change history for who added it and when.",
        "For AdminSDHolder fix the ACL here; SDProp copies it to protected objects hourly."],
       needs=("security descriptors",), mitre=("T1222.001", "T1098"), refs=(MS_ACL,),
       sources=("LDAP:nTSecurityDescriptor",),
       equivalent=("PingCastle:NEEDS_VERIFICATION", "PurpleKnight:NEEDS_VERIFICATION", "BloodHound:GenericAll/WriteDacl edges"),
       detect="Events 5136 (needs auditing of Directory Service Changes) and 4662.",
       fp="Exchange, Entra Connect and delegation tools may add legitimate ACEs; verify each.")
def acl002(s: Snapshot):
    if not s.sds:
        return not_evaluated("No security descriptors were readable.")
    ok, names, hits = trusted_sids(s), sid_names(s), []
    for label, sd in s.sds.items():
        for ace in _live_allows(sd):
            if ace.sid in ok:
                continue
            rights = dangerous_rights(ace)
            if rights:
                hits.append((names.get(ace.sid, ace.sid), "%s: %s" % (label, ", ".join(rights))))
    return failed("%d dangerous ACE(s) found." % len(hits), hits) if hits \
        else passed("No dangerous ACEs for untrusted principals.")


@check("ADS-ACL-003", "Unexpected owner on sensitive objects", CAT, Severity.HIGH,
       "The owner of the domain root, AdminSDHolder, the Domain Controllers OU or a Tier 0 "
       "group is not Administrators, Domain Admins, Enterprise Admins or SYSTEM. An owner can "
       "always rewrite the DACL.",
       ["Set the owner to Domain Admins or Administrators."],
       needs=("security descriptors",), mitre=("T1222.001",), refs=(MS_ACL,),
       sources=("LDAP:nTSecurityDescriptor",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def acl003(s: Snapshot):
    if not s.sds:
        return not_evaluated("No security descriptors were readable.")
    ok, names = trusted_sids(s) - {"S-1-3-0", "S-1-5-10", "S-1-5-9"}, sid_names(s)
    hits = [(label, "owner: " + names.get(sd.owner or "", sd.owner or "unknown"))
            for label, sd in s.sds.items() if sd.owner and sd.owner not in ok]
    return failed("%d object(s) have an unexpected owner." % len(hits), hits) if hits \
        else passed("Owners are as expected.")
