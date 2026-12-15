"""Common Active Directory attack vectors not covered by the v0.1 modules.

Everything here is evaluated from the read-only snapshot: object ACLs of Tier 0 accounts,
domain controllers, OUs and GPOs, gMSA password readers, replication metadata of Tier 0
groups, and a handful of well-known misconfigurations.
"""

from __future__ import annotations

from ..core import Severity
from ..sd import (
    DS_CONTROL_ACCESS, DS_CREATE_CHILD, DS_SELF, DS_WRITE_PROP, GENERIC_ALL, USER_FORCE_CHANGE_PASSWORD,
    WRITE_DAC, WRITE_OWNER, Ace,
)
from ..snapshot import TIER0_GROUPS, UAC_PASSWD_NOTREQD, Snapshot
from .acl import dangerous_rights, sid_names, trusted_sids
from .base import DAY, age_days, check, failed, not_evaluated, obj, passed, warning

ACC = "Account hygiene"
PRIV = "Privileged access"
ACL = "ACL and delegation"
KRB = "Kerberos"
DOM = "Domain configuration"
COMP = "Computers and operating systems"
MS_BP = ("https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-"
         "practices/best-practices-for-securing-active-directory")
BH_EDGES = "https://bloodhound.specterops.io/resources/edges/overview"

KEY_CREDENTIAL_LINK = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
ALLOWED_TO_ACT = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
SPN_ATTRIBUTE = "f3a64788-5306-11d1-a9c5-0000f80367c1"
DMSA_CLASS = "0feb936f-47b3-49f2-9386-1dedc2c23765"      # msDS-DelegatedManagedServiceAccount
BROAD = {"S-1-1-0": "Everyone", "S-1-5-7": "Anonymous Logon", "S-1-5-11": "Authenticated Users",
         "S-1-5-32-545": "Users", "S-1-5-32-554": "Pre-Windows 2000 Compatible Access"}


def broad_sids(s: Snapshot) -> dict[str, str]:
    out = dict(BROAD)
    if s.domain_sid:
        out[s.domain_sid + "-513"] = "Domain Users"
        out[s.domain_sid + "-515"] = "Domain Computers"
    return out


def tier0_sids(s: Snapshot) -> set[str]:
    """Principals allowed to control Tier 0: the trusted base set, every Tier 0 group and
    the built-in key/DC groups that hold default rights on these objects."""
    out = trusted_sids(s) | {g["sid"] for name, g in s.groups.items() if name in TIER0_GROUPS}
    d = s.domain_sid
    if d:
        out |= {d + "-516", d + "-498", d + "-521", d + "-526", d + "-527", d + "-512", d + "-519"}
    out |= {m["sid"] for name in TIER0_GROUPS for m in s.groups.get(name, {}).get("members", [])}
    return out


def takeover_rights(ace: Ace) -> list[str]:
    """Rights that hand over control of a user or computer object."""
    rights = dangerous_rights(ace)
    if ace.mask & DS_CONTROL_ACCESS and ace.object_type == USER_FORCE_CHANGE_PASSWORD:
        rights.append("ForceChangePassword")
    if ace.mask & (DS_WRITE_PROP | DS_SELF):
        if ace.object_type == KEY_CREDENTIAL_LINK:
            rights.append("Write msDS-KeyCredentialLink (shadow credentials)")
        elif ace.object_type == ALLOWED_TO_ACT:
            rights.append("Write msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD)")
        elif ace.object_type == SPN_ATTRIBUTE and ace.mask & DS_WRITE_PROP:
            rights.append("Write servicePrincipalName (targeted Kerberoasting)")
    return rights


def live_allows(sd) -> list[Ace]:
    return [a for a in (sd.aces if sd else ()) if a.is_allow and a.applies_to_object]


def _cn(dn: str) -> str:
    return dn.split(",", 1)[0].split("=", 1)[-1]


# ---- accounts -------------------------------------------------------------------------
@check("ADS-ACC-012", "Guest account enabled", ACC, Severity.MEDIUM,
       "The built-in Guest account (RID 501) is enabled.",
       ["Disable the Guest account (it is disabled by default)."],
       needs=("users",), mitre=("T1078.001",), refs=(MS_BP,), sources=("LDAP:userAccountControl",),
       equivalent=("PingCastle:A-Guest",),
       impact="None expected; nothing should depend on Guest.")
def acc012(s: Snapshot):
    hits = [obj(u) for u in s.users if u["sid"].endswith("-501") and u["enabled"]]
    return failed("The Guest account is enabled.", hits) if hits else passed("Guest is disabled.")


@check("ADS-ACC-013", "Readable password attributes (userPassword and similar)", ACC, Severity.HIGH,
       "Accounts with a value in userPassword, unixUserPassword, unicodePwd or msSFU30Password. "
       "Only existence is tested through the search filter; the value is never requested. "
       "Depending on dSHeuristics these attributes can hold a clear-text or weakly protected "
       "password that many users can read.",
       ["Clear the attribute on every listed account and reset the account password.",
        "Find and fix the application or script that writes it."],
       needs=("userpassword",), mitre=("T1552",), refs=(MS_BP,),
       sources=("LDAP:filter (userPassword=*)",), equivalent=("PingCastle:A-UnixPwd",),
       impact="Legacy UNIX/NIS integrations that read the attribute stop working.")
def acc013(s: Snapshot):
    hits = [(sam, "password attribute populated") for sam in s.userpassword_accounts]
    return failed("%d account(s) store a password in a readable attribute." % len(hits), hits) \
        if hits else passed("No account has userPassword or similar populated.")


@check("ADS-ACC-014", "Pre-created computer accounts with a predictable password", ACC, Severity.HIGH,
       "Enabled computer accounts with PASSWD_NOTREQD that have never logged on. Accounts "
       "created as 'pre-Windows 2000 compatible' get a password equal to the lower-case "
       "computer name, which anyone can use to obtain a TGT. Other computers with "
       "PASSWD_NOTREQD are a WARNING.",
       ["Reset the computer account (Reset Account in ADUC) or delete unused pre-created accounts.",
        "Stop pre-staging with the pre-Windows 2000 option."],
       needs=("computers",), mitre=("T1078.002",),
       refs=("https://www.trustedsec.com/blog/diving-into-pre-created-computer-accounts",),
       sources=("LDAP:userAccountControl", "LDAP:lastLogonTimestamp"),
       impact="A machine that is still meant to join with this account needs re-staging.")
def acc014(s: Snapshot):
    flagged = [c for c in s.computers if c["enabled"] and c["uac"] & UAC_PASSWD_NOTREQD and not c.get("is_dc")]
    never = [obj(c, " (never logged on)") for c in flagged if not c.get("last_logon")]
    if never:
        return failed("%d pre-created computer account(s) were never used." % len(never), never)
    if flagged:
        return warning("%d computer account(s) carry PASSWD_NOTREQD." % len(flagged),
                       [obj(c) for c in flagged])
    return passed("No computer account carries PASSWD_NOTREQD.")


# ---- privileged groups ------------------------------------------------------------------
@check("ADS-PRIV-006", "Pre-Windows 2000 Compatible Access is over-populated", PRIV, Severity.MEDIUM,
       "Everyone or Anonymous Logon in the group is FAIL (anonymous directory reads). "
       "Authenticated Users is WARNING: it widens read access to many attributes.",
       ["Remove Everyone, Anonymous Logon and Authenticated Users unless a documented legacy "
        "system (NT4-era RAS, some NAS) needs them."],
       needs=("extra groups",), mitre=("T1087.002",), refs=(MS_BP,),
       sources=("LDAP:member of S-1-5-32-554",), equivalent=("PingCastle:A-PreWin2000Other",),
       impact="Very old applications that enumerate users anonymously can break.")
def priv006(s: Snapshot):
    group = s.extra_groups.get("Pre-Windows 2000 Compatible Access")
    if not group or not group.get("exists"):
        return not_evaluated("The group was not found.")
    members = " ".join(group["members"]).upper()
    bad = [(n, group["dn"]) for sid, n in (("S-1-1-0", "Everyone"), ("S-1-5-7", "Anonymous Logon"))
           if "CN=%s," % sid in members]
    if bad:
        return failed("The group contains %s." % ", ".join(b[0] for b in bad), bad)
    if "CN=S-1-5-11," in members:
        return warning("The group contains Authenticated Users.", [("Authenticated Users", group["dn"])])
    return passed("Only expected members.")


@check("ADS-PRIV-007", "DnsAdmins has members", PRIV, Severity.HIGH,
       "Members of DnsAdmins can make the DNS service on a domain controller load an arbitrary "
       "DLL (ServerLevelPluginDll) and therefore run code as SYSTEM on the DC. Treat the group "
       "as Tier 0. Non-empty is WARNING.",
       ["Empty DnsAdmins, or move DNS administration to Tier 0 admins only.",
        "Monitor changes to the group and to ServerLevelPluginDll."],
       needs=("extra groups",), mitre=("T1574.002", "T1068"),
       refs=("https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-overview",),
       sources=("LDAP:member of DnsAdmins",),
       detect="Event 770 in the DNS Server log; registry change of ServerLevelPluginDll.",
       impact="DNS delegation to non-admins must be redesigned.")
def priv007(s: Snapshot):
    group = s.extra_groups.get("DnsAdmins")
    if not group or not group.get("exists"):
        return passed("No DnsAdmins group (DNS not AD-integrated or renamed).")
    if group["members"]:
        return warning("DnsAdmins has %d member(s)." % len(group["members"]),
                       [(_cn(m), m) for m in group["members"]])
    return passed("DnsAdmins is empty.")


@check("ADS-PRIV-008", "Recent changes to Tier 0 group membership", PRIV, Severity.MEDIUM,
       "Direct members added to a Tier 0 group in the last 30 days, read from replication "
       "metadata (msDS-ReplValueMetaData) so no audit log is needed. WARNING for review: "
       "unexpected additions are a classic persistence step.",
       ["Confirm each addition against a change ticket; remove unknown members and investigate."],
       needs=("group changes",), mitre=("T1098", "T1078.002"),
       refs=("https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-replvaluemetadata",),
       sources=("LDAP:msDS-ReplValueMetaData",),
       detect="Events 4728, 4732, 4756 on DCs.", fp="Planned admin onboarding appears here.")
def priv008(s: Snapshot):
    recent = [c for c in s.group_changes if c.get("added") and not c.get("removed")
              and (age_days(s, c["added"]) or 999) <= 30]
    if not recent:
        return passed("No member was added to a Tier 0 group in the last 30 days.")
    return warning("%d recent addition(s) to Tier 0 groups." % len(recent),
                   [(_cn(c["member"]), "%s: added %.0f day(s) ago" % (c["group"], age_days(s, c["added"])))
                    for c in recent])


# ---- ACL attack paths --------------------------------------------------------------------
def _object_hits(s: Snapshot, kind: str) -> list[tuple[str, str]]:
    ok, names, hits = tier0_sids(s), sid_names(s), []
    for dn, item in s.object_sds.items():
        if item["kind"] != kind:
            continue
        sd = item["sd"]
        if sd.owner and sd.owner not in ok:
            hits.append((names.get(sd.owner, sd.owner), "%s: owner" % dn))
        for ace in live_allows(sd):
            if ace.sid in ok:
                continue
            rights = takeover_rights(ace)
            if rights:
                hits.append((names.get(ace.sid, ace.sid), "%s: %s" % (dn, ", ".join(rights))))
    return sorted(set(hits))


@check("ADS-ACL-004", "GPO edit rights for non-Tier 0 principals", ACL, Severity.CRITICAL,
       "Principals outside Tier 0 with GenericAll, GenericWrite, WriteDacl or WriteOwner on a "
       "Group Policy object, or owning it. FAIL when the GPO is linked to the domain root, the "
       "Domain Controllers OU or an OU holding Tier 0 objects (code execution on DCs or as "
       "Tier 0); otherwise WARNING. The SYSVOL file permissions are not compared.",
       ["Remove the edit rights; delegate GPO editing only to Tier 0 or to a GPO admin group "
        "that only edits GPOs linked below Tier 0.",
        "Check the GPO's SYSVOL folder permissions as well."],
       needs=("gpos", "ous"), mitre=("T1484.001",), refs=(BH_EDGES,),
       sources=("LDAP:nTSecurityDescriptor of groupPolicyContainer", "LDAP:gPLink"),
       equivalent=("BloodHound:GPLink + GenericWrite",),
       detect="Event 5136 on groupPolicyContainer objects; versionNumber changes.")
def acl004(s: Snapshot):
    if not s.gpos:
        return not_evaluated("No GPO objects were readable.")
    sensitive = _tier0_linked_gpos(s)
    ok, names = tier0_sids(s), sid_names(s)
    crit, other = [], []
    for gpo in s.gpos:
        sd = gpo.get("sd")
        if sd is None:
            continue
        found = []
        if sd.owner and sd.owner not in ok:
            found.append((sd.owner, "owner"))
        for ace in live_allows(sd):
            if ace.sid not in ok:
                rights = [r for r in dangerous_rights(ace) if r != "AllExtendedRights"]
                if rights:
                    found.append((ace.sid, ", ".join(rights)))
        for sid, right in found:
            row = (names.get(sid, sid), "%s %s: %s" % (gpo["name"] or gpo["guid"], gpo["guid"], right))
            (crit if gpo["guid"] in sensitive else other).append(row)
    if crit:
        return failed("%d edit right(s) on GPOs linked where Tier 0 lives." % len(crit), crit + other)
    if other:
        return warning("%d edit right(s) on GPOs for non-Tier 0 principals." % len(other), other)
    return passed("Only Tier 0 principals can edit GPOs.")


def _tier0_linked_gpos(s: Snapshot) -> set[str]:
    locations = {c["dn"].upper() for c in s.dc_computers()}
    locations |= {m["dn"].upper() for n in TIER0_GROUPS for m in s.groups.get(n, {}).get("members", [])}
    out = {link["guid"] for key in ("domain", "dc_ou") for link in s.gpo_links.get(key, [])}
    for ou in s.ous:
        suffix = "," + ou["dn"].upper()
        if any(loc.endswith(suffix) for loc in locations):
            out |= {link["guid"] for link in ou.get("links", [])}
    return out


@check("ADS-ACL-005", "Control over Tier 0 accounts", ACL, Severity.CRITICAL,
       "Principals outside Tier 0 that own a Tier 0 account or hold GenericAll, GenericWrite, "
       "WriteDacl, WriteOwner, ForceChangePassword, or write access to msDS-KeyCredentialLink "
       "or servicePrincipalName on it. Each is a one-step path to Tier 0. Group nesting and "
       "deny entries are not resolved.",
       ["Remove the ACE; for accounts protected by AdminSDHolder fix AdminSDHolder too.",
        "Investigate when and by whom the ACE was added (event 5136)."],
       needs=("object acls",), mitre=("T1098", "T1556"), refs=(BH_EDGES,),
       sources=("LDAP:nTSecurityDescriptor of Tier 0 members",),
       equivalent=("BloodHound:GenericAll/ForceChangePassword/AddKeyCredentialLink edges",),
       detect="Events 4724 (password reset), 5136, 4738 on Tier 0 accounts.")
def acl005(s: Snapshot):
    if not any(v["kind"] == "tier0" for v in s.object_sds.values()):
        return not_evaluated("No Tier 0 account ACL was readable.")
    hits = _object_hits(s, "tier0")
    return failed("%d takeover right(s) on Tier 0 accounts." % len(hits), hits) if hits \
        else passed("No non-Tier 0 principal controls a Tier 0 account.")


@check("ADS-ACL-006", "Control over domain controller computer objects", ACL, Severity.CRITICAL,
       "Principals outside Tier 0 that own a DC computer object or can write to it "
       "(GenericAll/GenericWrite/WriteDacl/WriteOwner, msDS-KeyCredentialLink, "
       "msDS-AllowedToActOnBehalfOfOtherIdentity). Any of these gives SYSTEM on the DC via "
       "shadow credentials or resource-based constrained delegation.",
       ["Remove the ACE and reset ownership of the DC object to Domain Admins.",
        "Remove any msDS-KeyCredentialLink or RBCD value that was not set by you."],
       needs=("object acls",), mitre=("T1098", "T1550.003"), refs=(BH_EDGES,),
       sources=("LDAP:nTSecurityDescriptor of DC computer objects",),
       equivalent=("BloodHound:AddKeyCredentialLink / WriteAccountRestrictions",),
       detect="Event 5136 on DC objects for msDS-KeyCredentialLink and msDS-AllowedToAct....")
def acl006(s: Snapshot):
    if not any(v["kind"] == "dc" for v in s.object_sds.values()):
        return not_evaluated("No DC object ACL was readable.")
    hits = _object_hits(s, "dc")
    return failed("%d takeover right(s) on DC objects." % len(hits), hits) if hits \
        else passed("Only Tier 0 controls the DC objects.")


@check("ADS-ACL-007", "dMSA creation rights (BadSuccessor)", ACL, Severity.CRITICAL,
       "With at least one Windows Server 2025 DC, a principal that can create a delegated "
       "managed service account (dMSA) in any OU can link it to any account, including Domain "
       "Admins, and obtain its privileges. FAIL for non-Tier 0 principals with CreateChild "
       "(all classes or dMSA), GenericAll, WriteDacl or WriteOwner on an OU. Without a 2025 DC "
       "the same rights are a WARNING (they become exploitable once one is added).",
       ["Remove CreateChild / GenericAll / WriteDacl / WriteOwner on OUs from non-admins.",
        "Install the Microsoft fix for CVE-2025-53779 on every Windows Server 2025 DC."],
       needs=("ous", "computers"), mitre=("T1098", "T1134"),
       refs=("https://www.akamai.com/blog/security-research/abusing-dmsa-for-privilege-escalation-in-active-directory",),
       sources=("LDAP:nTSecurityDescriptor of organizationalUnit",),
       detect="Event 5137 for msDS-DelegatedManagedServiceAccount objects; 5136 on "
              "msDS-ManagedAccountPrecededByLink.")
def acl007(s: Snapshot):
    if not s.ous:
        return not_evaluated("No OU was readable.")
    ok, names, hits = tier0_sids(s), sid_names(s), set()
    for ou in s.ous:
        for ace in live_allows(ou.get("sd")):
            if ace.sid in ok:
                continue
            create = ace.mask & DS_CREATE_CHILD and ace.object_type in (None, DMSA_CLASS)
            if create or ace.mask & (GENERIC_ALL | WRITE_DAC | WRITE_OWNER):
                hits |= {(names.get(ace.sid, ace.sid), ou["dn"])}
    if not hits:
        return passed("No non-Tier 0 principal can create a dMSA.")
    has2025 = any("2025" in (c.get("os") or "") for c in s.dc_computers())
    text = "%d OU right(s) allow dMSA creation by non-Tier 0 principals." % len(hits)
    return failed(text + " A Windows Server 2025 DC is present.", sorted(hits)) if has2025 \
        else warning(text + " No Windows Server 2025 DC yet.", sorted(hits))


@check("ADS-ACL-008", "Broad groups with write access to OUs", ACL, Severity.HIGH,
       "Everyone, Authenticated Users, Domain Users, Domain Computers or Users hold "
       "GenericAll, GenericWrite, WriteDacl, WriteOwner or unrestricted CreateChild on an OU. "
       "Everyone in the domain can then take over or plant objects in that OU.",
       ["Remove the ACE from the OU (and from the parent it is inherited from)."],
       needs=("ous",), mitre=("T1222.001",), refs=(BH_EDGES,),
       sources=("LDAP:nTSecurityDescriptor of organizationalUnit",))
def acl008(s: Snapshot):
    if not s.ous:
        return not_evaluated("No OU was readable.")
    broad, hits = broad_sids(s), set()
    for ou in s.ous:
        for ace in live_allows(ou.get("sd")):
            if ace.sid not in broad:
                continue
            rights = [r for r in dangerous_rights(ace) if r != "AllExtendedRights"]
            if ace.mask & DS_CREATE_CHILD and ace.object_type is None:
                rights.append("CreateChild")
            if rights:
                hits |= {(broad[ace.sid], "%s: %s" % (ou["dn"], ", ".join(rights)))}
    return failed("%d broad write right(s) on OUs." % len(hits), sorted(hits)) if hits \
        else passed("No broad group can write to an OU.")


# ---- Kerberos / service accounts ---------------------------------------------------------
@check("ADS-KRB-011", "gMSA passwords readable by broad or non-Tier 0 principals", KRB, Severity.HIGH,
       "msDS-GroupMSAMembership names who may retrieve a gMSA password. FAIL when a broad group "
       "may read it, or when the gMSA is in a Tier 0 group and a non-Tier 0 principal may read it.",
       ["Limit PrincipalsAllowedToRetrieveManagedPassword to the computers that run the service."],
       needs=("gmsa",), mitre=("T1555",), refs=(BH_EDGES,),
       sources=("LDAP:msDS-GroupMSAMembership",), equivalent=("BloodHound:ReadGMSAPassword",),
       detect="Event 4662 with the msDS-ManagedPassword property GUID.")
def krb011(s: Snapshot):
    if not s.gmsas:
        return passed("No group managed service account exists.")
    broad, names, ok = broad_sids(s), sid_names(s), tier0_sids(s)
    privileged = {m["dn"] for n in TIER0_GROUPS for m in s.groups.get(n, {}).get("members", [])}
    hits = []
    for g in s.gmsas:
        for ace in live_allows(g.get("readers")):
            if ace.sid in broad or (g["dn"] in privileged and ace.sid not in ok):
                hits.append((g["sam"], "readable by " + names.get(ace.sid, ace.sid)))
    return failed("%d gMSA password reader(s) are too broad." % len(hits), hits) if hits \
        else passed("gMSA password readers are restricted.")


# ---- domain configuration ----------------------------------------------------------------
@check("ADS-DOM-011", "Operator groups excluded from AdminSDHolder", DOM, Severity.MEDIUM,
       "Character 16 of dSHeuristics (dwAdminSDExMask) removes Account, Server, Print or Backup "
       "Operators from AdminSDHolder protection, so their ACLs can drift and be abused.",
       ["Set the 16th character of dSHeuristics back to 0, then let SDProp run."],
       needs=("config",), mitre=("T1098",),
       refs=("https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e5899be4-862e-496f-9a38-33950617d2c5",),
       sources=("LDAP:dSHeuristics",))
def dom011(s: Snapshot):
    value = s.config.get("dsheuristics") or ""
    if len(value) < 16 or value[15] in "0":
        return passed("No operator group is excluded.")
    try:
        mask = int(value[15], 16)
    except ValueError:
        return warning("dSHeuristics character 16 is '%s'." % value[15])
    groups = [n for bit, n in ((1, "Account Operators"), (2, "Server Operators"),
                               (4, "Print Operators"), (8, "Backup Operators")) if mask & bit]
    return failed("Excluded from AdminSDHolder: %s." % ", ".join(groups), [(g, "dSHeuristics") for g in groups])


UNSUPPORTED = ("windows xp", "windows vista", "windows 7", "windows 8", "server 2003", "server 2008",
               "server 2012", "windows 2000", "nt 4")


@check("ADS-COMP-001", "Active computers on unsupported Windows versions", COMP, Severity.HIGH,
       "Enabled computers that logged on in the last 90 days and run an operating system that "
       "no longer gets security updates (XP, Vista, 7, 8.x, Server 2003-2012 R2). Windows 10 "
       "outside LTSC is a WARNING (only paid Extended Security Updates keep it patched). "
       "The OS string in AD is self-reported by the computer.",
       ["Upgrade or isolate the listed systems; if they must stay, put them in a segmented "
        "network without Tier 0 logons and confirm ESU coverage."],
       needs=("computers",), mitre=("T1210",),
       refs=("https://learn.microsoft.com/en-us/lifecycle/products/",),
       sources=("LDAP:operatingSystem", "LDAP:lastLogonTimestamp"),
       equivalent=("PingCastle:S-OS-*",))
def comp001(s: Snapshot):
    active = [c for c in s.computers if c["enabled"] and (age_days(s, c.get("last_logon")) or 999) <= 90]
    old, win10 = [], []
    for c in active:
        os_name = (c.get("os") or "").lower()
        if any(x in os_name for x in UNSUPPORTED):
            old.append(obj(c, " (%s)" % c.get("os")))
        elif "windows 10" in os_name and "ltsc" not in os_name and "ltsb" not in os_name:
            win10.append(obj(c, " (%s)" % c.get("os")))
    if old:
        return failed("%d active computer(s) run an unsupported OS." % len(old), old + win10)
    if win10:
        return warning("%d active Windows 10 computer(s) depend on ESU." % len(win10), win10)
    return passed("All active computers run a supported OS.")


__all__ = ["broad_sids", "tier0_sids", "takeover_rights", "live_allows", "DAY"]
