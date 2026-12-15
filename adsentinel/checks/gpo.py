"""SYSVOL checks. Findings carry paths and line numbers, never secret values."""

from __future__ import annotations

from ..core import Severity
from ..snapshot import Snapshot
from .base import check, failed, passed, warning

CAT = "Group Policy and SYSVOL"


@check("ADS-GPO-001", "Group Policy Preferences passwords", CAT, Severity.CRITICAL,
       "SYSVOL XML files with a non-empty cpassword attribute. The AES key is published by "
       "Microsoft, so any domain user can decrypt these values (MS14-025). The tool reports "
       "the file and line only.",
       ["Remove the setting from the GPO, delete the XML value and change the exposed password.",
        "Use LAPS for local administrator passwords."],
       needs=("sysvol",), mitre=("T1552.006",),
       refs=("https://support.microsoft.com/en-us/topic/ms14-025-vulnerability-in-group-policy-preferences-could-allow-elevation-of-privilege-may-13-2014-60734e15-af79-26ca-ea53-8cd617073c30",),
       sources=("SYSVOL:Policies\\*.xml",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       detect="File access auditing on SYSVOL XML files.")
def gpo001(s: Snapshot):
    hits = [f for f in s.sysvol if f["kind"] == "gpp-cpassword"]
    return failed("%d GPP file(s) contain a cpassword." % len(hits),
                  [(h["path"], "line %d" % h["line"]) for h in hits]) if hits \
        else passed("No GPP passwords found in SYSVOL.")


@check("ADS-GPO-002", "Credential-looking lines in SYSVOL scripts", CAT, Severity.HIGH,
       "Script and configuration files in SYSVOL with 'password=' style text, "
       "'net use /user' with a password, or -AsPlainText. The text is not stored.",
       ["Remove the credential, rotate it and use a vault or gMSA."],
       needs=("sysvol",), mitre=("T1552.001",), refs=("https://learn.microsoft.com/en-us/powershell/",),
       sources=("SYSVOL:scripts",),
       fp="Lines such as 'password=%1' or documentation text can match.")
def gpo002(s: Snapshot):
    hits = [f for f in s.sysvol if f["kind"] == "script-credential"]
    return failed("%d line(s) look like credentials." % len(hits),
                  [(h["path"], "line %d" % h["line"]) for h in hits[:500]]) if hits \
        else passed("No credential-looking lines in SYSVOL.")


DEFAULT_DOMAIN_POLICY = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
BROAD = {"s-1-1-0", "s-1-5-11", "s-1-5-32-545", "s-1-5-32-546", "everyone",
         "authenticated users", "users", "guests", "domain users", "domain guests",
         "domain computers", "anonymous logon", "s-1-5-7"}
DANGEROUS_RIGHTS = {
    "SeDebugPrivilege": "debug programs (read any process memory)",
    "SeTcbPrivilege": "act as part of the operating system",
    "SeLoadDriverPrivilege": "load kernel drivers",
    "SeBackupPrivilege": "back up files (read any file)",
    "SeRestorePrivilege": "restore files (write any file)",
    "SeTakeOwnershipPrivilege": "take ownership of objects",
    "SeCreateTokenPrivilege": "create a token object",
    "SeEnableDelegationPrivilege": "enable accounts for delegation",
    "SeSyncAgentPrivilege": "synchronize directory service data",
    "SeImpersonatePrivilege": "impersonate a client",
    "SeAssignPrimaryTokenPrivilege": "replace a process-level token",
}


def _scope(s: Snapshot, tmpl: dict) -> str:
    """'domain' or 'dc' if an enabled link exists there, 'other' if not, 'unknown' without link data."""
    if not s.gpo_links:
        return "unknown"
    guid = tmpl["gpo"].upper()
    for name in ("domain", "dc_ou"):
        if any(l["guid"].upper() == guid and not l["disabled"] for l in s.gpo_links.get(name, [])):
            return "domain" if name == "domain" else "dc"
    return "other"


def _verdict(s: Snapshot, hits: list, noun: str, none_text: str):
    """hits are (template, object, detail). FAIL if any hit applies at domain/DC scope or scope is unknown."""
    if not hits:
        return passed(none_text)
    rows = []
    for tmpl, where, detail in hits:
        scope = _scope(s, tmpl)
        rows.append((scope, where, detail if scope in ("domain", "dc") else
                     detail + (" [GPO not linked to the domain or DC OU]" if scope == "other" else "")))
    if any(r[0] != "other" for r in rows):
        return failed("%d %s." % (len(rows), noun), [(w, d) for _, w, d in rows])
    return warning("%d %s, all in GPOs not linked to the domain root or the Domain Controllers OU "
                   "(they may still apply to other OUs)." % (len(rows), noun), [(w, d) for _, w, d in rows])


def _broad(principal: str) -> bool:
    p = principal.strip().lower()
    return p in BROAD or (p.startswith("s-1-5-21-") and p.rsplit("-", 1)[-1] in ("513", "514", "515"))


@check("ADS-GPO-003", "Dangerous user rights for broad groups", CAT, Severity.CRITICAL,
       "GPO security templates that grant powerful privileges (debug, backup, restore, load "
       "driver, take ownership, delegation, impersonation and similar) to Everyone, "
       "Authenticated Users, Users, Domain Users, Domain Computers or Guests.",
       ["Grant these rights only to named administrative groups, or remove the assignment."],
       needs=("gpo_templates",), mitre=("T1068", "T1078.002"),
       refs=("https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/user-rights-assignment",),
       sources=("SYSVOL:GptTmpl.inf [Privilege Rights]",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       fp="Only the principals written in the template are read; group nesting is not resolved.")
def gpo003(s: Snapshot):
    hits = []
    for tmpl in s.gpo_templates:
        for right, principals in tmpl["rights"].items():
            if right in DANGEROUS_RIGHTS:
                for principal in principals:
                    if _broad(principal):
                        hits.append((tmpl, tmpl["gpo"] or tmpl["path"],
                                     "%s granted to %s: %s" % (right, principal, DANGEROUS_RIGHTS[right])))
    return _verdict(s, hits, "dangerous right assignment(s)", "No dangerous rights are granted to broad groups.")


def _int(value: str, position: int = 0) -> int | None:
    try:
        return int(value.split(",")[position].strip())
    except (ValueError, IndexError):
        return None


@check("ADS-GPO-004", "Weak settings defined in GPO security templates", CAT, Severity.HIGH,
       "Security templates that set reversible password encryption, no password complexity, "
       "a short minimum length, no lockout, an enabled guest account, LM/NTLMv1 authentication, "
       "stored LM hashes, disabled LDAP or SMB signing, or anonymous SID lookups. Only settings "
       "that a GPO defines are reported; which GPO wins is not evaluated.",
       ["Correct the setting in the GPO, or remove the weaker GPO and set the value in the Default Domain Policy."],
       needs=("gpo_templates",), mitre=("T1110", "T1557.001", "T1003"),
       refs=("https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/security-policy-settings",),
       sources=("SYSVOL:GptTmpl.inf [System Access] [Registry Values]",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       fp="A weak setting in an unlinked or overridden GPO has no effect.")
def gpo004(s: Snapshot):
    severe, minor = [], []
    scopes = {(t["gpo"] or t["path"]): _scope(s, t) for t in s.gpo_templates}
    for tmpl in s.gpo_templates:
        where = tmpl["gpo"] or tmpl["path"]
        sa, reg = tmpl["system_access"], tmpl["registry"]
        if sa.get("ClearTextPassword") == "1":
            severe.append((where, "reversible password encryption enabled"))
        if sa.get("PasswordComplexity") == "0":
            minor.append((where, "password complexity disabled"))
        length = _int(sa.get("MinimumPasswordLength", ""))
        if length is not None and length < 12:
            minor.append((where, "minimum password length %d" % length))
        if sa.get("LockoutBadCount") == "0":
            minor.append((where, "account lockout disabled"))
        if sa.get("EnableGuestAccount") == "1":
            severe.append((where, "guest account enabled"))
        for key, value in reg.items():
            name = key.replace("/", "\\").split("\\")[-1].lower()
            number = _int(value, 1)
            if number is None:
                continue
            if name == "lmcompatibilitylevel" and number < 3:
                severe.append((where, "LmCompatibilityLevel %d allows LM/NTLMv1" % number))
            elif name == "nolmhash" and number == 0:
                severe.append((where, "LM hashes are stored"))
            elif name == "ldapserverintegrity" and number < 2:
                severe.append((where, "LDAP signing not required"))
            elif name == "requiresecuritysignature" and number == 0 and "lanmanserver" in key.lower():
                minor.append((where, "SMB server signing not required"))
            elif name == "restrictanonymous" and number == 0:
                minor.append((where, "anonymous enumeration not restricted"))
    note = " [GPO not linked to the domain or DC OU]"
    for item in [i for i in severe if scopes[i[0]] == "other"]:
        severe.remove(item)
        minor.append((item[0], item[1] + note))
    minor = [(w, d if scopes[w] != "other" or d.endswith(note) else d + note) for w, d in minor]
    if severe:
        return failed("%d weak setting(s), %d of them severe." % (len(severe) + len(minor), len(severe)),
                      severe + minor)
    return warning("%d weak setting(s) defined." % len(minor), minor) if minor \
        else passed("No weak settings found in GPO security templates.")


AUDIT_SUCCESS, AUDIT_FAILURE = 1, 2
REQUIRED_AUDIT = {
    "{0cce923f-69ae-11d9-bed3-505054503030}": ("Credential Validation", 3),
    "{0cce9242-69ae-11d9-bed3-505054503030}": ("Kerberos Authentication Service", 3),
    "{0cce9240-69ae-11d9-bed3-505054503030}": ("Kerberos Service Ticket Operations", 3),
    "{0cce9235-69ae-11d9-bed3-505054503030}": ("User Account Management", 3),
    "{0cce9236-69ae-11d9-bed3-505054503030}": ("Computer Account Management", 1),
    "{0cce9237-69ae-11d9-bed3-505054503030}": ("Security Group Management", 3),
    "{0cce923c-69ae-11d9-bed3-505054503030}": ("Directory Service Changes", 1),
    "{0cce923b-69ae-11d9-bed3-505054503030}": ("Directory Service Access", 1),
    "{0cce9215-69ae-11d9-bed3-505054503030}": ("Logon", 3),
    "{0cce921b-69ae-11d9-bed3-505054503030}": ("Special Logon", 1),
    "{0cce9228-69ae-11d9-bed3-505054503030}": ("Sensitive Privilege Use", 3),
    "{0cce922f-69ae-11d9-bed3-505054503030}": ("Audit Policy Change", 1),
    "{0cce922b-69ae-11d9-bed3-505054503030}": ("Process Creation", 1),
}


@check("ADS-GPO-005", "Advanced audit policy for domain controllers", CAT, Severity.MEDIUM,
       "Whether the advanced audit policy (audit.csv) of GPOs linked to the domain root or the "
       "Domain Controllers OU enables the subcategories that detection depends on: Kerberos "
       "tickets, credential validation, account and group changes, directory service access and "
       "changes, logons, sensitive privilege use, policy changes and process creation. Settings of "
       "several GPOs are combined; precedence between them is not evaluated.",
       ["Enable the missing subcategories (success and failure where listed) in a GPO linked to the Domain Controllers OU.",
        "Enable 'Force audit policy subcategory settings' so these settings override the legacy categories."],
       needs=("audit_policies",), mitre=("T1562.002",),
       refs=("https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations",),
       sources=("SYSVOL:audit.csv",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       detect="Events 4768, 4769, 4662, 5136 and 4728 only appear when the matching subcategory is enabled.",
       fp="Audit policy set only through the legacy [Event Audit] section, a local policy or a tool "
          "outside Group Policy is not seen.")
def gpo005(s: Snapshot):
    combined: dict[str, int] = {}
    for tmpl in s.audit_policies:
        if _scope(s, tmpl) == "other":
            continue
        for guid, value in tmpl["settings"].items():
            combined[guid] = combined.get(guid, 0) | value
    gaps = []
    for guid, (name, needed) in REQUIRED_AUDIT.items():
        have = combined.get(guid, 0)
        if have & needed != needed:
            want = "success and failure" if needed == 3 else "success"
            gaps.append((name, "needs %s, configured: %s" % (
                want, {0: "not configured", 1: "success only", 2: "failure only", 3: "success and failure"}[have & 3])))
    return warning("%d audit subcategor%s not fully enabled." % (len(gaps), "y is" if len(gaps) == 1 else "ies are"),
                   gaps) if gaps else passed("All required audit subcategories are enabled.")
