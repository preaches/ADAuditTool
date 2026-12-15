"""Kerberos and delegation checks."""

from __future__ import annotations

from ..core import Severity
from ..snapshot import (
    UAC_DONT_REQ_PREAUTH, UAC_ENCRYPTED_TEXT_PWD_ALLOWED, UAC_TRUSTED_FOR_DELEGATION,
    UAC_TRUSTED_TO_AUTH_FOR_DELEGATION, UAC_USE_DES_KEY_ONLY, Snapshot,
)
from .base import age_days, check, failed, not_evaluated, obj, passed, warning

CAT = "Kerberos"
MS_KERB = "https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview"
MS_GMSA = "https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview"
MS_PROT = "https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group"


def _real_users(s: Snapshot):
    return [u for u in s.users if u["enabled"] and u["sam"].lower() != "krbtgt"]


def dc_names(s: Snapshot) -> set[str]:
    names: set[str] = set()
    for c in s.computers:
        if c.get("is_dc"):
            names |= {c["sam"].rstrip("$").lower(), c.get("dns", "").split(".")[0].lower()}
    names.discard("")
    return names


@check("ADS-KRB-001", "Kerberoastable privileged accounts", CAT, Severity.CRITICAL,
       "Enabled user accounts with a servicePrincipalName that are members (directly or "
       "nested) of Tier 0 groups or have adminCount=1. Any domain user can request their "
       "service ticket and crack the password offline. FAIL if any exist. The tool never "
       "requests tickets.",
       ["Remove the SPN from privileged accounts, or move the service to a gMSA.",
        "If an SPN is unavoidable, set a random password of 25+ characters and AES-only encryption.",
        "Never run services under Domain Admins."],
       needs=("users", "groups"), mitre=("T1558.003",), refs=(MS_GMSA,),
       sources=("LDAP:servicePrincipalName", "LDAP:userAccountControl", "LDAP:adminCount"),
       ldap_filter="(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))",
       equivalent=("PingCastle:NEEDS_VERIFICATION", "PurpleKnight:NEEDS_VERIFICATION"),
       detect="Event 4769 with ticket encryption type 0x17 from unusual clients; many 4769 for one account.",
       fp="Legacy service accounts may be required; replace rather than ignore.")
def krb001(s: Snapshot):
    priv = s.privileged_dns()
    hits = [u for u in _real_users(s) if u["spn"] and (u["dn"] in priv or u["admin_count"] == 1)]
    if hits:
        return failed("%d privileged account(s) are Kerberoastable." % len(hits),
                      [obj(u) for u in hits])
    return passed("No enabled privileged account has an SPN.")


@check("ADS-KRB-002", "Kerberoastable user accounts", CAT, Severity.MEDIUM,
       "All enabled user accounts (except krbtgt) that carry an SPN. Reported as a "
       "warning because risk depends on password strength, which the tool cannot see.",
       ["Migrate services to group managed service accounts (gMSA).",
        "For remaining accounts use 25+ character random passwords and enforce AES."],
       needs=("users",), mitre=("T1558.003",), refs=(MS_GMSA,),
       sources=("LDAP:servicePrincipalName",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       detect="Event 4769 with encryption type 0x17.")
def krb002(s: Snapshot):
    hits = [u for u in _real_users(s) if u["spn"]]
    if not hits:
        return passed("No enabled user account has an SPN.")
    old = [u for u in hits if (age_days(s, u["pwd_last_set"]) or 0) > 365]
    return warning("%d account(s) with SPN; %d with a password older than 365 days."
                   % (len(hits), len(old)), [obj(u) for u in hits])


@check("ADS-KRB-003", "AS-REP roastable accounts", CAT, Severity.HIGH,
       "Enabled users with 'Do not require Kerberos preauthentication' "
       "(userAccountControl bit 0x400000). Anyone can request an encrypted blob to crack "
       "offline. The tool does not send AS-REQ messages.",
       ["Clear 'Do not require Kerberos preauthentication' on these accounts.",
        "If required for a legacy application, set a long random password."],
       needs=("users",), mitre=("T1558.004",), refs=(MS_KERB,),
       sources=("LDAP:userAccountControl",),
       ldap_filter="(userAccountControl:1.2.840.113556.1.4.803:=4194304)",
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       detect="Event 4768 with PreAuthType 0.")
def krb003(s: Snapshot):
    hits = [u for u in _real_users(s) if u["uac"] & UAC_DONT_REQ_PREAUTH]
    return failed("%d account(s) do not require preauthentication." % len(hits),
                  [obj(u) for u in hits]) if hits else passed("Preauthentication is required everywhere.")


@check("ADS-KRB-004", "Unconstrained delegation", CAT, Severity.HIGH,
       "Enabled users and non-DC computers with TRUSTED_FOR_DELEGATION (0x80000). Any "
       "account that authenticates to such a host leaves a forwardable TGT there.",
       ["Replace with constrained or resource-based constrained delegation.",
        "Add privileged accounts to Protected Users and set 'sensitive and cannot be delegated'."],
       needs=("users", "computers"), mitre=("T1558",), refs=(MS_KERB,),
       sources=("LDAP:userAccountControl",),
       ldap_filter="(userAccountControl:1.2.840.113556.1.4.803:=524288)",
       equivalent=("PingCastle:P-UnconstrainedDelegation",),
       impact="Applications relying on delegation can fail until reconfigured.")
def krb004(s: Snapshot):
    hits = [c for c in s.computers if c["enabled"] and not c["is_dc"]
            and c["uac"] & UAC_TRUSTED_FOR_DELEGATION]
    hits += [u for u in s.users if u["enabled"] and u["uac"] & UAC_TRUSTED_FOR_DELEGATION]
    return failed("%d object(s) allow unconstrained delegation." % len(hits),
                  [obj(h) for h in hits]) if hits else passed("No unconstrained delegation outside DCs.")


@check("ADS-KRB-005", "Constrained delegation to domain controllers or with protocol transition",
       CAT, Severity.HIGH,
       "msDS-AllowedToDelegateTo entries pointing at a domain controller (FAIL), or "
       "protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION, 0x1000000) enabled "
       "(WARNING).",
       ["Remove delegation to DC services unless explicitly designed.",
        "Disable protocol transition where Kerberos-only delegation is enough."],
       needs=("users", "computers"), mitre=("T1558",), refs=(MS_KERB,),
       sources=("LDAP:msDS-AllowedToDelegateTo", "LDAP:userAccountControl"),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def krb005(s: Snapshot):
    dcs = dc_names(s)
    bad, pt = [], []
    for rec in [*s.users, *s.computers]:
        if not rec["enabled"] or not rec["delegate_to"]:
            continue
        hosts = {t.split("/")[1].split(":")[0].split(".")[0].lower()
                 for t in rec["delegate_to"] if t.count("/") >= 1}
        if hosts & dcs:
            bad.append(obj(rec))
        elif rec["uac"] & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION:
            pt.append(obj(rec))
    if bad:
        return failed("%d account(s) may delegate to domain controllers." % len(bad), bad)
    if pt:
        return warning("%d account(s) use protocol transition." % len(pt), pt)
    return passed("No risky constrained delegation found.")


@check("ADS-KRB-006", "Resource-based constrained delegation on DCs or privileged accounts",
       CAT, Severity.HIGH,
       "msDS-AllowedToActOnBehalfOfOtherIdentity is set on a domain controller computer "
       "object or on a Tier 0 user. Writers of this attribute can impersonate users to it.",
       ["Clear the attribute unless documented.",
        "Restrict who can write it (see ACL checks)."],
       needs=("users", "computers", "groups"), mitre=("T1558",), refs=(MS_KERB,),
       sources=("LDAP:msDS-AllowedToActOnBehalfOfOtherIdentity",))
def krb006(s: Snapshot):
    priv = s.privileged_dns()
    hits = [c for c in s.computers if c["is_dc"] and c["rbcd"]]
    hits += [u for u in s.users if u["rbcd"] and (u["dn"] in priv or u["admin_count"] == 1)]
    return failed("%d sensitive object(s) have RBCD configured." % len(hits),
                  [obj(h) for h in hits]) if hits else passed("No RBCD on DCs or Tier 0 accounts.")


@check("ADS-KRB-007", "DES-only or reversible password encryption", CAT, Severity.HIGH,
       "Enabled accounts with USE_DES_KEY_ONLY (0x200000) or "
       "ENCRYPTED_TEXT_PWD_ALLOWED (0x80). Both weaken stored credentials.",
       ["Clear both flags and reset the password so new AES keys are generated."],
       needs=("users", "computers"), mitre=("T1556",), refs=(MS_KERB,),
       sources=("LDAP:userAccountControl",),
       equivalent=("PingCastle:S-DesEnabled", "PingCastle:A-ReversiblePwd"))
def krb007(s: Snapshot):
    mask = UAC_USE_DES_KEY_ONLY | UAC_ENCRYPTED_TEXT_PWD_ALLOWED
    hits = [r for r in [*s.users, *s.computers] if r["enabled"] and r["uac"] & mask]
    return failed("%d account(s) use DES-only or reversible encryption." % len(hits),
                  [obj(h) for h in hits]) if hits else passed("No DES-only or reversible flags set.")


@check("ADS-KRB-008", "krbtgt password age", CAT, Severity.HIGH,
       "Age of the krbtgt password. Older than 365 days FAIL, older than 180 days WARNING. "
       "A stolen krbtgt key allows golden tickets until it is reset twice.",
       ["Reset krbtgt twice, with a full replication cycle (and at least the maximum "
        "ticket lifetime) between resets.",
        "Use Microsoft's published krbtgt reset procedure and monitor for errors."],
       needs=("users",), mitre=("T1558.001",), refs=("https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password",),
       sources=("LDAP:pwdLastSet",), equivalent=("PingCastle:NEEDS_VERIFICATION",),
       impact="A reset invalidates existing tickets. Do the second reset only after replication.")
def krb008(s: Snapshot):
    user = next((u for u in s.users if u["sam"].lower() == "krbtgt"), None)
    if not user or user["pwd_last_set"] is None:
        return not_evaluated("krbtgt account or its pwdLastSet was not readable.")
    days = age_days(s, user["pwd_last_set"])
    text = "krbtgt password is %d days old." % days
    if days > 365:
        return failed(text, [obj(user)])
    if days > 180:
        return warning(text, [obj(user)])
    return passed(text)


@check("ADS-KRB-009", "Shadow credentials (msDS-KeyCredentialLink)", CAT, Severity.HIGH,
       "Accounts with msDS-KeyCredentialLink values. On DCs or Tier 0 users this is FAIL; "
       "elsewhere WARNING, since Windows Hello for Business legitimately uses it. Only "
       "the number of values is stored, never key material.",
       ["Clear unexpected values from privileged accounts and DCs.",
        "Restrict write access to this attribute to Key Admins / Enterprise Key Admins."],
       needs=("users", "computers", "groups"), mitre=("T1556",),
       refs=("https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/",),
       sources=("LDAP:msDS-KeyCredentialLink",))
def krb009(s: Snapshot):
    priv = s.privileged_dns()
    sensitive = [c for c in s.computers if c["is_dc"] and c["keycred_count"]]
    sensitive += [u for u in s.users if u["keycred_count"] and u["dn"] in priv]
    other = [r for r in [*s.users, *s.computers] if r["keycred_count"] and r not in sensitive]
    if sensitive:
        return failed("%d sensitive object(s) have key credentials." % len(sensitive),
                      [obj(x) for x in sensitive])
    if other:
        return warning("%d object(s) have key credentials; verify they come from "
                       "Windows Hello for Business." % len(other), [obj(x) for x in other])
    return passed("No key credentials found.")


@check("ADS-KRB-010", "Service accounts without AES advertised", CAT, Severity.LOW,
       "Enabled user accounts with an SPN where msDS-SupportedEncryptionTypes does not "
       "include AES128 (0x8) or AES256 (0x10). Actual ticket encryption depends on KDC policy and available keys.",
       ["Set msDS-SupportedEncryptionTypes to 24 (AES128+AES256) after confirming support.",
        "Reset the password afterwards so AES keys exist."],
       needs=("users",), mitre=("T1558.003",), refs=(MS_KERB,),
       sources=("LDAP:msDS-SupportedEncryptionTypes",),
       equivalent=("PingCastle:S-AesNotEnabled", "ANSSI:vuln3_kerberos_properties_encryption"),
       impact="Clients and services that only support RC4 will fail to authenticate.")
def krb010(s: Snapshot):
    hits = [u for u in _real_users(s) if u["spn"] and not u["enc_types"] & 0x18]
    return warning("%d service account(s) do not advertise AES." % len(hits),
                   [obj(h) for h in hits]) if hits else passed("All service accounts advertise AES.")
