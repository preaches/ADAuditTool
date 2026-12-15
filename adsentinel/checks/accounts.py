"""Account hygiene checks."""

from __future__ import annotations

import calendar
import time

from ..core import Severity
from ..snapshot import (
    UAC_DONT_EXPIRE_PASSWORD, UAC_NOT_DELEGATED, UAC_PASSWD_NOTREQD, Snapshot,
)
from .base import age_days, check, failed, not_evaluated, obj, passed, warning

CAT = "Account hygiene"
PRIV_SID_SUFFIXES = ("-500", "-512", "-518", "-519", "-516", "-498")
MS_ACCT = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"


def created_epoch(text: str) -> float | None:
    try:
        return float(calendar.timegm(time.strptime(text.split(".")[0], "%Y%m%d%H%M%S")))
    except ValueError:
        return None


def _enabled(s: Snapshot):
    return [u for u in s.users if u["enabled"]]


def _priv_users(s: Snapshot):
    priv = s.privileged_dns()
    return [u for u in _enabled(s) if u["dn"] in priv]


@check("ADS-ACC-001", "Accounts that may have an empty password", CAT, Severity.HIGH,
       "Enabled accounts with PASSWD_NOTREQD (0x20). They may exist with no password.",
       ["Clear the flag and set a strong password; verify none are used by legacy software."],
       needs=("users", "computers"), mitre=("T1078.002",), refs=(MS_ACCT,),
       sources=("LDAP:userAccountControl",),
       ldap_filter="(userAccountControl:1.2.840.113556.1.4.803:=32)",
       equivalent=("PingCastle:S-PwdNotRequired",),
       fp="The flag only permits an empty password; it does not prove one is set.")
def acc001(s: Snapshot):
    hits = [r for r in [*s.users, *s.computers] if r["enabled"] and r["uac"] & UAC_PASSWD_NOTREQD]
    return failed("%d account(s) have PASSWD_NOTREQD." % len(hits), [obj(h) for h in hits]) \
        if hits else passed("No account has PASSWD_NOTREQD.")


@check("ADS-ACC-002", "Privileged accounts with non-expiring passwords", CAT, Severity.HIGH,
       "Enabled Tier 0 users with DONT_EXPIRE_PASSWORD (0x10000).",
       ["Remove the flag for interactive admin accounts.",
        "Use gMSA for services, or a documented rotation process."],
       needs=("users", "groups"), mitre=("T1078.002",), refs=(MS_ACCT,),
       sources=("LDAP:userAccountControl",),
       equivalent=("PingCastle:S-PwdNeverExpires",))
def acc002(s: Snapshot):
    hits = [u for u in _priv_users(s) if u["uac"] & UAC_DONT_EXPIRE_PASSWORD]
    return failed("%d privileged account(s) never expire." % len(hits), [obj(h) for h in hits]) \
        if hits else passed("All privileged accounts have expiring passwords.")


@check("ADS-ACC-003", "Stale enabled user accounts", CAT, Severity.LOW,
       "Enabled users with no logon for 180+ days (lastLogonTimestamp, accurate to about "
       "14 days) and created more than 180 days ago.",
       ["Disable accounts after review, then delete after a retention period."],
       needs=("users",), mitre=("T1078.002",), refs=(MS_ACCT,),
       sources=("LDAP:lastLogonTimestamp",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       fp="Seasonal, emergency and service accounts can look inactive.")
def acc003(s: Snapshot):
    hits = []
    for u in _enabled(s):
        made = created_epoch(u["created"])
        if made and (s.collected_at - made) / 86400 < 180:
            continue
        days = age_days(s, u["last_logon"])
        if days is None or days > 180:
            hits.append(u)
    return warning("%d enabled user(s) look stale." % len(hits), [obj(h) for h in hits]) \
        if hits else passed("No stale enabled users.")


@check("ADS-ACC-004", "Computer accounts with an old machine password", CAT, Severity.LOW,
       "Enabled non-DC computers whose password is older than 90 days. Windows rotates "
       "it every 30 days by default.",
       ["Review and disable or remove abandoned computers.",
        "Check that automatic machine password change is not disabled by policy."],
       needs=("computers",), refs=(MS_ACCT,), sources=("LDAP:pwdLastSet",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def acc004(s: Snapshot):
    hits = [c for c in s.computers if c["enabled"] and not c["is_dc"]
            and (age_days(s, c["pwd_last_set"]) or 0) > 90]
    return warning("%d computer account(s) have a password older than 90 days." % len(hits),
                   [obj(h) for h in hits]) if hits else passed("Machine passwords are current.")


@check("ADS-ACC-005", "SID history present", CAT, Severity.MEDIUM,
       "Accounts with sIDHistory. FAIL if it contains a privileged or well-known "
       "administrative RID (500, 512, 516, 518, 519), WARNING otherwise.",
       ["Remove SID history after migrations are complete.",
        "For privileged SIDs investigate immediately: this is a known persistence technique."],
       needs=("users", "computers"), mitre=("T1134.005",), refs=(MS_ACCT,),
       sources=("LDAP:sIDHistory",),
       equivalent=("PingCastle:S-SIDHistory", "ANSSI:vuln3_sidhistory_present"),
       detect="Event 4765 / 4766 (SID history added).")
def acc005(s: Snapshot):
    recs = [r for r in [*s.users, *s.computers] if r["sid_history"]]
    if not recs:
        return passed("No SID history found.")
    bad = [r for r in recs if any(h.endswith(PRIV_SID_SUFFIXES) for h in r["sid_history"])]
    if bad:
        return failed("%d account(s) carry privileged SIDs in sIDHistory." % len(bad),
                      [obj(b) for b in bad])
    return warning("%d account(s) have SID history." % len(recs), [obj(r) for r in recs])


@check("ADS-ACC-006", "Credential-looking text in description or info", CAT, Severity.HIGH,
       "Objects whose description or info attribute matches 'password=...' style text. "
       "Only the object name is reported, never the text.",
       ["Remove the text, rotate the credential, and search for related exposure."],
       needs=("users", "computers"), mitre=("T1552",), refs=(MS_ACCT,),
       sources=("LDAP:description", "LDAP:info"),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       fp="Text like 'password reset by helpdesk' may match without containing a secret.")
def acc006(s: Snapshot):
    hits = [r for r in [*s.users, *s.computers] if r["secret_in_text"]]
    return failed("%d object(s) have credential-looking text." % len(hits),
                  [obj(h) for h in hits]) if hits else passed("No credential-looking text found.")


@check("ADS-ACC-007", "Privileged accounts that can be delegated", CAT, Severity.MEDIUM,
       "Enabled Tier 0 users without 'Account is sensitive and cannot be delegated' "
       "(userAccountControl bit 0x100000).",
       ["Set the flag on all Tier 0 accounts, or add them to Protected Users."],
       needs=("users", "groups"), mitre=("T1558",), refs=(MS_ACCT,),
       sources=("LDAP:userAccountControl",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       impact="Accounts used for delegated scenarios will stop being delegated.")
def acc007(s: Snapshot):
    hits = [u for u in _priv_users(s) if not u["uac"] & UAC_NOT_DELEGATED]
    return warning("%d privileged account(s) can be delegated." % len(hits),
                   [obj(h) for h in hits]) if hits else passed("All privileged accounts are marked sensitive.")


@check("ADS-ACC-008", "Orphaned adminCount=1 accounts", CAT, Severity.MEDIUM,
       "Users with adminCount=1 that are no longer members of any enumerated Tier 0 "
       "group. They keep a locked-down ACL from AdminSDHolder and may hide old privilege.",
       ["Reset adminCount to 0 and re-enable ACL inheritance after confirming "
        "the account is no longer privileged."],
       needs=("users", "groups"), mitre=("T1078.002",), refs=(MS_ACCT,),
       sources=("LDAP:adminCount",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       fp="Members of groups outside the enumerated set (for example Exchange) can appear.")
def acc008(s: Snapshot):
    priv = s.privileged_dns()
    hits = [u for u in s.users if u["admin_count"] == 1 and u["dn"] not in priv
            and u["sam"].lower() != "krbtgt"]
    return warning("%d account(s) have an orphaned adminCount." % len(hits),
                   [obj(h) for h in hits]) if hits else passed("No orphaned adminCount values.")


@check("ADS-ACC-009", "Privileged accounts missing from Protected Users", CAT, Severity.LOW,
       "Enabled Tier 0 users that are not members of Protected Users (domain level 2012 R2+).",
       ["Add admin accounts to Protected Users after testing; do not add service accounts."],
       needs=("users", "groups", "domain"), mitre=("T1558",), refs=("https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group",),
       sources=("LDAP:memberOf",),
       equivalent=("PingCastle:P-ProtectedUsers", "ANSSI:vuln3_protected_users"),
       impact="Protected Users disables NTLM, DES/RC4 and delegation for the account.")
def acc009(s: Snapshot):
    if s.domain.get("behavior", 0) < 6:
        return not_evaluated("Protected Users needs domain functional level 2012 R2 or higher.")
    group = s.groups.get("Protected Users", {})
    if not group.get("exists"):
        return not_evaluated("Protected Users group was not found.")
    protected = {m["dn"] for m in group["members"]}
    hits = [u for u in _priv_users(s) if u["dn"] not in protected]
    return warning("%d privileged account(s) are not protected." % len(hits),
                   [obj(h) for h in hits]) if hits else passed("All privileged accounts are in Protected Users.")


@check("ADS-ACC-010", "Hidden privilege through primaryGroupID", CAT, Severity.HIGH,
       "Users whose primaryGroupID is 512, 518 or 519. Primary group membership is not "
       "listed in the group's member attribute and is often missed by reviews.",
       ["Set primaryGroupID back to 513 and add the account to the group explicitly if needed."],
       needs=("users",), mitre=("T1098",), refs=(MS_ACCT,), sources=("LDAP:primaryGroupID",))
def acc010(s: Snapshot):
    hits = [u for u in s.users if u["primary_group"] in (512, 518, 519)]
    return failed("%d account(s) use a privileged primary group." % len(hits),
                  [obj(h) for h in hits]) if hits else passed("No privileged primary groups.")


@check("ADS-ACC-011", "Built-in Administrator password age", CAT, Severity.LOW,
       "The RID 500 account is enabled and its password is older than 365 days.",
       ["Rotate its password, or disable it and use named admin accounts; store the "
        "credential in a vault or LAPS-style process."],
       needs=("users", "domain"), refs=(MS_ACCT,), sources=("LDAP:pwdLastSet",))
def acc011(s: Snapshot):
    sid = s.domain_sid + "-500"
    user = next((u for u in s.users if u["sid"] == sid), None)
    if not user:
        return not_evaluated("RID 500 account was not found.")
    if user["enabled"] and (age_days(s, user["pwd_last_set"]) or 0) > 365:
        return warning("Built-in Administrator is enabled with a password older than a year.",
                       [obj(user)])
    return passed("Built-in Administrator is disabled or rotated recently.")
