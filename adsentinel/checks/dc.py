"""Hardening checks for the domain controller the tool runs on (local registry, read-only)."""

from __future__ import annotations

from ..core import Severity
from ..localhost import LSA, NTDS, SMB, registry_key
from ..snapshot import Snapshot
from .base import check, failed, not_evaluated, passed, warning

CAT = "Domain controller hardening"
MS_HARD = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"
NEEDS = ("registry",)
DEFAULT_SECURITY = {"kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", ""}


def reg(s: Snapshot, key: str, name: str):
    return s.registry.get(registry_key(key, name))


def _where(s: Snapshot) -> str:
    return " (DC: %s)" % s.server if s.server else ""


@check("ADS-DC-001", "NTLM compatibility level", CAT, Severity.HIGH,
       "LmCompatibilityLevel below 3 is FAIL (LM/NTLMv1 responses accepted); 3 or 4 is "
       "WARNING; 5 (NTLMv2 only) passes. Missing value means the OS default.",
       ["Set 'Network security: LAN Manager authentication level' to 5 after auditing NTLM use."],
       needs=NEEDS, mitre=("T1557.001",), refs=(MS_HARD,), sources=("Registry:Lsa\\LmCompatibilityLevel",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       impact="Old clients and NAS devices may fail to authenticate.")
def dc001(s: Snapshot):
    v = reg(s, LSA, "LmCompatibilityLevel")
    if v is None:
        return warning("LmCompatibilityLevel is not set (OS default)." + _where(s))
    text = "LmCompatibilityLevel is %s.%s" % (v, _where(s))
    return failed(text) if v < 3 else warning(text) if v < 5 else passed(text)


@check("ADS-DC-002", "LM hash storage", CAT, Severity.HIGH,
       "NoLMHash is 0, so LM hashes of new passwords are stored.",
       ["Set 'Do not store LAN Manager hash value on next password change' to Enabled."],
       needs=NEEDS, mitre=("T1003",), refs=(MS_HARD,), sources=("Registry:Lsa\\NoLMHash",))
def dc002(s: Snapshot):
    v = reg(s, LSA, "NoLMHash")
    return failed("LM hashes are stored." + _where(s)) if v == 0 else passed("LM hash storage is off or default.")


@check("ADS-DC-003", "WDigest clear-text credentials", CAT, Severity.CRITICAL,
       "UseLogonCredential is 1, so clear-text passwords are kept in LSASS memory.",
       ["Set UseLogonCredential to 0 (or delete it) via GPO."],
       needs=NEEDS, mitre=("T1003.001",), refs=(MS_HARD,),
       sources=("Registry:WDigest\\UseLogonCredential",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def dc003(s: Snapshot):
    v = reg(s, r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")
    return failed("WDigest stores clear-text credentials." + _where(s)) if v == 1 else passed("WDigest is not enabled.")


@check("ADS-DC-004", "LSA protection (RunAsPPL)", CAT, Severity.MEDIUM,
       "RunAsPPL is not 1 or 2, so LSASS runs without Protected Process Light.",
       ["Enable 'Configure LSASS to run as a protected process' and reboot."],
       needs=NEEDS, mitre=("T1003.001",),
       refs=("https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection",),
       sources=("Registry:Lsa\\RunAsPPL",), impact="Unsigned authentication plug-ins stop loading.")
def dc004(s: Snapshot):
    v = reg(s, LSA, "RunAsPPL")
    return passed("LSA runs as a protected process.") if v in (1, 2) \
        else warning("LSA protection is not enabled." + _where(s))


@check("ADS-DC-005", "LDAP signing requirement", CAT, Severity.HIGH,
       "LDAPServerIntegrity is below 2 on the DC, so unsigned LDAP binds are accepted.",
       ["Set 'Domain controller: LDAP server signing requirements' to Require signing.",
        "Audit with event 2889 first."],
       needs=NEEDS, mitre=("T1557",),
       refs=("https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server",),
       sources=("Registry:NTDS\\Parameters\\LDAPServerIntegrity",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       impact="Clients that use unsigned simple binds will fail.")
def dc005(s: Snapshot):
    v = reg(s, NTDS, "LDAPServerIntegrity")
    if v is None:
        return failed("LDAPServerIntegrity is not set (default: signing not required)." + _where(s))
    return passed("LDAP signing is required.") if v >= 2 else failed("LDAP signing is not required." + _where(s))


@check("ADS-DC-006", "LDAP channel binding", CAT, Severity.MEDIUM,
       "LdapEnforceChannelBinding is 0 or missing (FAIL) or 1 (WARNING, when supported).",
       ["Set channel binding to Always (2) after reviewing event 3039/3040."],
       needs=NEEDS, mitre=("T1557",),
       refs=("https://support.microsoft.com/en-us/topic/use-the-ldapenforcechannelbinding-registry-entry-to-make-ldap-authentication-over-ssl-tls-more-secure-e9ecfa27-5e57-8519-6ba3-d2c06b21812e",),
       sources=("Registry:NTDS\\Parameters\\LdapEnforceChannelBinding",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def dc006(s: Snapshot):
    v = reg(s, NTDS, "LdapEnforceChannelBinding")
    if not v:
        return failed("LDAP channel binding is not enforced." + _where(s))
    return warning("Channel binding is set to 'when supported'.") if v == 1 else passed("Channel binding is always enforced.")


@check("ADS-DC-007", "Netlogon secure channel enforcement (Zerologon)", CAT, Severity.CRITICAL,
       "FullSecureChannelProtection is 0. Current updates enforce it regardless of the value; "
       "an explicit 0 indicates a deliberate or legacy weakening (CVE-2020-1472).",
       ["Delete the value or set it to 1; install current security updates."],
       needs=NEEDS, mitre=("T1210",),
       refs=("https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e",),
       sources=("Registry:Netlogon\\Parameters\\FullSecureChannelProtection",))
def dc007(s: Snapshot):
    v = reg(s, r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "FullSecureChannelProtection")
    return failed("Secure channel protection is explicitly disabled." + _where(s)) if v == 0 else passed("No explicit Netlogon weakening.")


@check("ADS-DC-008", "SMB signing required on the DC", CAT, Severity.MEDIUM,
       "RequireSecuritySignature is not 1 for the SMB server.",
       ["Enable 'Microsoft network server: Digitally sign communications (always)'."],
       needs=NEEDS, mitre=("T1557.001",), refs=(MS_HARD,),
       sources=("Registry:LanmanServer\\Parameters\\RequireSecuritySignature",),
       impact="Very old SMB clients cannot connect.")
def dc008(s: Snapshot):
    v = reg(s, SMB, "RequireSecuritySignature")
    return passed("SMB signing is required.") if v == 1 else failed("SMB signing is not required." + _where(s))


@check("ADS-DC-009", "SMBv1 server enabled", CAT, Severity.HIGH,
       "The SMB1 value is 1. A missing value means the OS default, which cannot be derived "
       "here (NOT_EVALUATED).",
       ["Remove the SMB1 feature: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol."],
       needs=NEEDS, mitre=("T1210",), refs=("https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3",),
       sources=("Registry:LanmanServer\\Parameters\\SMB1",), impact="SMB1-only devices lose access.")
def dc009(s: Snapshot):
    v = reg(s, SMB, "SMB1")
    if v is None:
        return not_evaluated("SMB1 value is not set; OS default applies.")
    return failed("SMBv1 is enabled." + _where(s)) if v == 1 else passed("SMBv1 is disabled.")


@check("ADS-DC-010", "Anonymous enumeration restrictions", CAT, Severity.MEDIUM,
       "RestrictAnonymousSAM is 0 or EveryoneIncludesAnonymous is 1 (FAIL); RestrictAnonymous "
       "is 0 (WARNING).",
       ["Enable the matching 'Network access' security options."],
       needs=NEEDS, mitre=("T1087",), refs=(MS_HARD,),
       sources=("Registry:Lsa\\RestrictAnonymousSAM", "Registry:Lsa\\EveryoneIncludesAnonymous"))
def dc010(s: Snapshot):
    if reg(s, LSA, "RestrictAnonymousSAM") == 0 or reg(s, LSA, "EveryoneIncludesAnonymous") == 1:
        return failed("Anonymous users can enumerate accounts or are part of Everyone." + _where(s))
    if reg(s, LSA, "RestrictAnonymous") == 0:
        return warning("RestrictAnonymous is 0." + _where(s))
    return passed("Anonymous enumeration is restricted.")


@check("ADS-DC-011", "Print Spooler on the domain controller", CAT, Severity.HIGH,
       "The Spooler service start type is not Disabled (4). Microsoft recommends disabling "
       "it on DCs (PrintNightmare, coercion attacks).",
       ["Stop and disable the Print Spooler service on all DCs."],
       needs=NEEDS, mitre=("T1210", "T1187"),
       refs=("https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527",),
       sources=("Registry:Services\\Spooler\\Start",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def dc011(s: Snapshot):
    v = reg(s, r"SYSTEM\CurrentControlSet\Services\Spooler", "Start")
    if v is None:
        return passed("Print Spooler service is not installed.")
    return passed("Print Spooler is disabled.") if v == 4 else failed("Print Spooler is not disabled." + _where(s))


@check("ADS-DC-012", "Strong certificate binding on the KDC", CAT, Severity.MEDIUM,
       "StrongCertificateBindingEnforcement below 2. Behaviour on fully updated builds "
       "should be confirmed (NEEDS_VERIFICATION).",
       ["Set StrongCertificateBindingEnforcement to 2 after reviewing KDC events 39-41."],
       needs=NEEDS, mitre=("T1649",),
       refs=("https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16",),
       sources=("Registry:Kdc\\StrongCertificateBindingEnforcement",))
def dc012(s: Snapshot):
    v = reg(s, r"SYSTEM\CurrentControlSet\Services\Kdc", "StrongCertificateBindingEnforcement")
    if v is None:
        return not_evaluated("Value is not set; default depends on the installed update level.")
    return passed("Full enforcement is configured.") if v == 2 else warning("Binding enforcement is %s." % v)


@check("ADS-DC-013", "DSRM administrator logon behaviour", CAT, Severity.HIGH,
       "DsrmAdminLogonBehavior is 2, letting the DSRM administrator log on while AD runs "
       "(a persistence technique); 1 is WARNING.",
       ["Delete the value or set it to 0."],
       needs=NEEDS, mitre=("T1098",), refs=(MS_HARD,),
       sources=("Registry:Lsa\\DsrmAdminLogonBehavior",))
def dc013(s: Snapshot):
    v = reg(s, LSA, "DsrmAdminLogonBehavior")
    if v == 2:
        return failed("DSRM administrator may log on while AD is running." + _where(s))
    return warning("DsrmAdminLogonBehavior is 1.") if v == 1 else passed("DSRM logon behaviour is default.")


@check("ADS-DC-014", "Unexpected LSA authentication or notification packages", CAT, Severity.MEDIUM,
       "Packages beyond the known defaults can indicate password filters or credential "
       "theft modules. The default list is NEEDS_VERIFICATION per OS build; review matches.",
       ["Verify each listed DLL against change records; remove unknown ones."],
       needs=NEEDS, mitre=("T1556.002", "T1547.002"), refs=(MS_HARD,),
       sources=("Registry:Lsa\\Security Packages", "Registry:Lsa\\Notification Packages"),
       fp="Legitimate password filters (for example banned-password tools) appear here.")
def dc014(s: Snapshot):
    sec = reg(s, LSA, "Security Packages") or []
    auth = reg(s, LSA, "Authentication Packages") or []
    notif = reg(s, LSA, "Notification Packages") or []
    as_list = lambda v: [v] if isinstance(v, str) else list(v)
    odd = [("Security Packages", p) for p in as_list(sec) if p.strip().lower() not in DEFAULT_SECURITY]
    odd += [("Authentication Packages", p) for p in as_list(auth) if p.strip().lower() not in ("msv1_0", "")]
    odd += [("Notification Packages", p) for p in as_list(notif) if p.strip().lower() not in ("scecli", "rassfm", "")]
    return warning("%d unexpected package entry(ies)." % len(odd), odd) if odd else passed("Only default packages are registered.")


@check("ADS-DC-015", "LLMNR enabled", CAT, Severity.LOW,
       "The DNSClient policy EnableMulticast is not 0, so LLMNR can be abused for "
       "name-poisoning on the DC network.",
       ["Disable multicast name resolution by GPO."],
       needs=NEEDS, mitre=("T1557.001",), refs=(MS_HARD,),
       sources=("Registry:Policies\\DNSClient\\EnableMulticast",))
def dc015(s: Snapshot):
    v = reg(s, r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast")
    return passed("LLMNR is disabled by policy.") if v == 0 else warning("LLMNR is not disabled by policy." + _where(s))
