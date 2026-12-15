"""Domain, forest and policy configuration checks."""

from __future__ import annotations

from ..core import Severity
from ..snapshot import Snapshot
from .base import check, failed, not_evaluated, obj, passed, warning

CAT = "Domain configuration"
MS_DOM = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"
LEVELS = {0: "2000", 1: "2003 interim", 2: "2003", 3: "2008", 4: "2008 R2", 5: "2012",
          6: "2012 R2", 7: "2016"}


@check("ADS-DOM-001", "MachineAccountQuota is above zero", CAT, Severity.HIGH,
       "ms-DS-MachineAccountQuota > 0 lets any authenticated user create computer "
       "accounts, a building block for RBCD, relay and noPac-style attacks.",
       ["Set ms-DS-MachineAccountQuota to 0 on the domain object.",
        "Delegate computer joins to a dedicated group instead."],
       needs=("domain",), mitre=("T1136.001",), refs=(MS_DOM,),
       sources=("LDAP:ms-DS-MachineAccountQuota",),
       equivalent=("PingCastle:NEEDS_VERIFICATION", "ANSSI:vuln4_user_accounts_machineaccountquota"),
       impact="Help desk and imaging processes that join machines as ordinary users will fail.")
def dom001(s: Snapshot):
    maq = s.domain["maq"]
    return failed("MachineAccountQuota is %d." % maq) if maq > 0 else passed("MachineAccountQuota is 0.")


@check("ADS-DOM-002", "Domain functional level", CAT, Severity.MEDIUM,
       "Domain functional level below 2012 R2 (6) is FAIL, below 2016 (7) is WARNING. Low "
       "levels block Protected Users, authentication policies and modern Kerberos protections.",
       ["Raise the functional level after all DCs run a supported OS.",
        "The change is one-way for domain level; take a backup first."],
       needs=("domain",), refs=(MS_DOM,), sources=("LDAP:msDS-Behavior-Version",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def dom002(s: Snapshot):
    level = s.domain["behavior"]
    name = LEVELS.get(level, str(level))
    if level < 0:
        return not_evaluated("Functional level could not be read.")
    if level < 6:
        return failed("Domain functional level is %s." % name)
    if level < 7:
        return warning("Domain functional level is %s." % name)
    return passed("Domain functional level is %s or newer." % name)


@check("ADS-DOM-003", "Unsupported domain controller operating systems", CAT, Severity.CRITICAL,
       "DCs running Windows Server 2012 R2 or older (FAIL: out of standard support). "
       "Windows Server 2016 is WARNING: its extended support ends in January 2027 "
       "(NEEDS_VERIFICATION of the exact date).",
       ["Promote DCs on a supported OS, demote and retire the old ones."],
       needs=("computers",), mitre=("T1210",), refs=("https://learn.microsoft.com/en-us/lifecycle/products/",),
       sources=("LDAP:operatingSystem",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def dom003(s: Snapshot):
    dcs = [c for c in s.computers if c["is_dc"]]
    if not dcs:
        return not_evaluated("No domain controllers were found.")
    old = [c for c in dcs if any(v in c["os"] for v in ("2000", "2003", "2008", "2012"))]
    near = [c for c in dcs if "2016" in c["os"]]
    if old:
        return failed("%d DC(s) run an unsupported OS." % len(old),
                      [(c["sam"], c["os"]) for c in old])
    if near:
        return warning("%d DC(s) run Windows Server 2016." % len(near),
                       [(c["sam"], c["os"]) for c in near])
    return passed("All DCs run a supported OS.")


@check("ADS-DOM-004", "Minimum password length", CAT, Severity.MEDIUM,
       "Default domain policy minimum length below 12 is FAIL, below 14 WARNING. "
       "ADS-DOM-010 reviews fine-grained policies separately. Effective policy per user remains unknown.",
       ["Raise the minimum length to 14 or more and prefer passphrases."],
       needs=("domain",), mitre=("T1110",), refs=(MS_DOM,), sources=("LDAP:minPwdLength",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def dom004(s: Snapshot):
    n = s.domain["min_pwd_length"]
    text = "Minimum password length is %d." % n
    return failed(text) if n < 12 else warning(text) if n < 14 else passed(text)


@check("ADS-DOM-005", "Account lockout policy", CAT, Severity.MEDIUM,
       "Lockout threshold 0 (never locks) is FAIL; more than 10 attempts is WARNING.",
       ["Set a threshold between 5 and 10 with a lockout duration of 15+ minutes."],
       needs=("domain",), mitre=("T1110",), refs=(MS_DOM,), sources=("LDAP:lockoutThreshold",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       impact="Aggressive thresholds raise the risk of lockout-based denial of service.")
def dom005(s: Snapshot):
    n = s.domain["lockout_threshold"]
    text = "Lockout threshold is %d." % n
    return failed(text) if n == 0 else warning(text) if n > 10 else passed(text)


@check("ADS-DOM-006", "Password complexity and reversible encryption", CAT, Severity.HIGH,
       "Domain policy has complexity disabled (pwdProperties bit 0x1 clear) or reversible "
       "encryption enabled (bit 0x10 set).",
       ["Enable complexity (or a banned password list) and disable reversible encryption."],
       needs=("domain",), mitre=("T1110", "T1003"), refs=(MS_DOM,), sources=("LDAP:pwdProperties",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def dom006(s: Snapshot):
    props = s.domain["pwd_properties"]
    issues = []
    if not props & 0x1:
        issues.append("complexity disabled")
    if props & 0x10:
        issues.append("reversible encryption enabled")
    return failed("Password policy: " + ", ".join(issues) + ".") if issues else passed("Complexity on, reversible off.")


@check("ADS-DOM-007", "AD Recycle Bin", CAT, Severity.LOW,
       "The Recycle Bin optional feature is not enabled, so deleted objects cannot be "
       "restored with their attributes.",
       ["Enable the Recycle Bin (one-way). Requires forest level 2008 R2 or higher."],
       needs=("config",), refs=("https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#ad_recycle_bin",),
       sources=("LDAP:msDS-EnabledFeatureBL",), impact="Enabling cannot be undone.")
def dom007(s: Snapshot):
    if "recycle_bin" not in s.config:
        return not_evaluated("Recycle Bin state was not readable.")
    return passed("Recycle Bin is enabled.") if s.config["recycle_bin"] \
        else warning("Recycle Bin is not enabled.")


@check("ADS-DOM-008", "Anonymous LDAP access allowed", CAT, Severity.HIGH,
       "dSHeuristics position 7 is 2, which permits anonymous LDAP operations.",
       ["Set the seventh dSHeuristics character to 0 (or clear the attribute)."],
       needs=("config",), mitre=("T1087.002",), refs=("https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/",),
       sources=("LDAP:dSHeuristics",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def dom008(s: Snapshot):
    value = s.config.get("dsheuristics", "")
    if len(value) >= 7 and value[6] == "2":
        return failed("dSHeuristics allows anonymous LDAP access.")
    return passed("Anonymous LDAP operations are not enabled by dSHeuristics.")


@check("ADS-DOM-009", "Only one writable domain controller", CAT, Severity.MEDIUM,
       "Fewer than two writable DCs means a single failure can take the domain down.",
       ["Add at least one more writable DC and test restore procedures."],
       needs=("computers",), refs=(MS_DOM,), sources=("LDAP:userAccountControl",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def dom009(s: Snapshot):
    writable = [c for c in s.computers if c["is_dc"] and not c["is_rodc"]]
    if not writable:
        return not_evaluated("No domain controllers were found.")
    return warning("Only %d writable DC." % len(writable), [obj(w) for w in writable]) \
        if len(writable) < 2 else passed("%d writable DCs." % len(writable))


@check("ADS-LAPS-001", "LAPS deployment and coverage", CAT, Severity.HIGH,
       "Neither legacy LAPS nor Windows LAPS schema attributes exist (FAIL), or fewer than "
       "100% of enabled non-DC computers have a LAPS password expiration time (WARNING).",
       ["Deploy Windows LAPS and extend the schema.",
        "Apply the policy to all workstation and server OUs."],
       needs=("schema", "computers"), mitre=("T1550.002",),
       refs=("https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview",),
       sources=("LDAP:ms-Mcs-AdmPwdExpirationTime", "LDAP:msLAPS-PasswordExpirationTime"),
       equivalent=("PingCastle:NEEDS_VERIFICATION",),
       fp="Machines that are not Windows or are newly joined may not have a password yet.")
def laps001(s: Snapshot):
    if not s.schema_attributes:
        return failed("No LAPS schema attributes found.")
    targets = [c for c in s.computers if c["enabled"] and not c["is_dc"]]
    missing = [c for c in targets if not (c["laps_legacy"] or c["laps_windows"])]
    if not targets:
        return not_evaluated("No member computers found.")
    covered = 100 * (len(targets) - len(missing)) // len(targets)
    if missing:
        return warning("LAPS covers %d%% of %d computers." % (covered, len(targets)),
                       [obj(m) for m in missing[:500]])
    return passed("All %d computers have a LAPS expiration time." % len(targets))


@check("ADS-DOM-010", "Fine-grained password policies", CAT, Severity.MEDIUM,
       "Password Settings Objects with reversible encryption (FAIL), or with a minimum length "
       "below 12, complexity off or no lockout (WARNING). Policies that apply to nobody are "
       "ignored. Which accounts each PSO covers is not resolved yet.",
       ["Correct the PSO settings, or remove PSOs that weaken the default domain policy."],
       needs=("psos",), mitre=("T1110",),
       refs=("https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#fine_grained_pswd_policy_mgmt",),
       sources=("LDAP:msDS-PasswordSettings",),
       equivalent=("PingCastle:NEEDS_VERIFICATION",))
def dom010(s: Snapshot):
    active = [p for p in s.psos if p["applies_to"]]
    bad = [(p["cn"], "reversible encryption enabled") for p in active if p["reversible"]]
    if bad:
        return failed("%d PSO(s) use reversible encryption." % len(bad), bad)
    weak = []
    for p in active:
        issues = []
        if p["min_length"] < 12:
            issues.append("minimum length %d" % p["min_length"])
        if not p["complexity"]:
            issues.append("complexity off")
        if p["lockout_threshold"] == 0:
            issues.append("no lockout")
        if issues:
            weak.append((p["cn"], ", ".join(issues)))
    return warning("%d PSO(s) are weak." % len(weak), weak) if weak else passed("PSOs are acceptable.")
