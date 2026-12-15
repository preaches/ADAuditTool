"""Checks over the remote host module (servers and clients reached from the DC)."""

from __future__ import annotations

from typing import Any

from ..core import Severity
from ..snapshot import TIER0_GROUPS, Snapshot
from .base import check, failed, not_evaluated, passed, warning

CAT = "Servers and clients"
NEEDS = ("hosts",)
SRC = "Remote host module"
MS_SMB = "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview"
RELAY = "https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview"
REG_LSA = r"SYSTEM\CurrentControlSet\Control\Lsa|"
REG_SRV = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|"


def reached(s: Snapshot) -> list[dict[str, Any]]:
    return [h for h in s.hosts if h.get("reachable")]


def with_data(s: Snapshot, key: str) -> list[dict[str, Any]]:
    return [h for h in reached(s) if h.get(key) is not None]


def hreg(h: dict[str, Any], key: str) -> Any:
    return (h.get("registry") or {}).get(key)


def where(h: dict[str, Any], note: str = "") -> tuple[str, str]:
    return (h["dns"], "%s%s" % (h.get("role", ""), (" - " + note) if note else ""))


def _no_hosts(s: Snapshot):
    if not s.hosts:
        return not_evaluated("No host was in scope.")
    if not reached(s):
        return not_evaluated("No host was reachable on TCP 445.")
    return None


def tier0_accounts(s: Snapshot) -> set[str]:
    return {m["sam"].lower() for n in TIER0_GROUPS for m in s.groups.get(n, {}).get("members", [])
            if m.get("sam")}


def account_sam(text: str) -> str:
    text = text.strip()
    if "\\" in text:
        text = text.split("\\", 1)[1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.lower()


@check("ADS-HOST-001", "SMB signing not required", CAT, Severity.HIGH,
       "Reachable hosts whose SMB server does not require signing (SMB2 NEGOTIATE "
       "SecurityMode). Such hosts accept relayed NTLM authentication, for example from a "
       "coerced domain controller. Domain controllers are listed first.",
       ["Enable 'Microsoft network server: Digitally sign communications (always)' by GPO.",
        "Windows 11 24H2 and Server 2025 require signing by default; older builds do not."],
       needs=NEEDS, mitre=("T1557.001",), refs=(MS_SMB,), sources=(SRC + ": SMB2 negotiate",),
       equivalent=("NetExec:--gen-relay-list",),
       impact="Very old clients and some NAS devices without signing support lose access; "
              "throughput on high-speed links drops slightly.")
def host001(s: Snapshot):
    if (r := _no_hosts(s)):
        return r
    hits = [where(h, "signing not required, dialect %s" % h["smb"].get("dialect") or "?")
            for h in reached(s) if h.get("smb", {}).get("signing_required") is False]
    return failed("%d host(s) do not require SMB signing." % len(hits), hits) if hits \
        else passed("Every reachable host requires SMB signing.")


@check("ADS-HOST-002", "SMBv1 enabled on hosts", CAT, Severity.HIGH,
       "Hosts that accept the SMB1 dialect 'NT LM 0.12'. SMBv1 is the protocol behind "
       "EternalBlue-class worms and lacks modern integrity protection.",
       ["Remove the SMB1 feature (Disable-WindowsOptionalFeature SMB1Protocol) or set SMB1=0."],
       needs=NEEDS, mitre=("T1210",),
       refs=("https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3",),
       sources=(SRC + ": SMB1 negotiate",),
       impact="Devices that only speak SMB1 (old scanners, XP) can no longer connect.")
def host002(s: Snapshot):
    if (r := _no_hosts(s)):
        return r
    hits = [where(h) for h in reached(s) if h.get("smb", {}).get("smb1")]
    return failed("%d host(s) accept SMBv1." % len(hits), hits) if hits \
        else passed("No reachable host accepts SMBv1.")


@check("ADS-HOST-003", "Shares writable or readable by broad groups", CAT, Severity.HIGH,
       "Share-level permissions (NetShareEnum level 502) granting write or full control to "
       "Everyone, Authenticated Users, Domain Users or Users, or any access to Anonymous, are "
       "FAIL. Broad read-only access is WARNING: effective access also depends on NTFS "
       "permissions, which are not read.",
       ["Grant share access to the groups that need it; keep NTFS permissions least-privileged.",
        "Look for scripts, backups and credentials on the listed shares."],
       needs=NEEDS, mitre=("T1039", "T1135"), refs=("https://learn.microsoft.com/en-us/windows-server/storage/file-server/file-server-smb-overview",),
       sources=(SRC + ": NetShareEnum",),
       fp="Share 'Everyone: Read' is the Windows default; the NTFS ACL usually restricts it.")
def host003(s: Snapshot):
    hosts = with_data(s, "shares")
    if not hosts:
        return not_evaluated("No share list was readable (needs local admin on the hosts).")
    bad, read = [], []
    for h in hosts:
        for share in h["shares"]:
            for e in share.get("exposure", []):
                row = ("\\\\%s\\%s" % (h["dns"], share["name"]),
                       "%s: %s%s" % (e["principal"], e["access"], " (%s)" % e["note"] if e.get("note") else ""))
                (bad if e["severity"] in ("Critical", "High") else read).append(row)
    if bad:
        return failed("%d broad write/anonymous share permission(s)." % len(bad), bad + read)
    if read:
        return warning("%d share(s) readable by broad groups at share level." % len(read), read)
    return passed("No share grants broad access.")


def _broad_local(s: Snapshot) -> dict[str, str]:
    out = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-7": "Anonymous Logon",
           "S-1-5-32-545": "Users", "S-1-5-4": "INTERACTIVE"}
    if s.domain_sid:
        out[s.domain_sid + "-513"] = "Domain Users"
        out[s.domain_sid + "-515"] = "Domain Computers"
    return out


@check("ADS-HOST-004", "Broad groups in local Administrators", CAT, Severity.CRITICAL,
       "Everyone, Authenticated Users, Domain Users, Domain Computers or Users is a member of "
       "the local Administrators group: every domain account is admin on that host and can "
       "dump the credentials of anyone who logs on there.",
       ["Remove the group; manage local admins with a GPO (Restricted Groups / LUGS) and LAPS."],
       needs=NEEDS, mitre=("T1078.002", "T1021.002"), refs=("https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models",),
       sources=(SRC + ": NetLocalGroupGetMembers",), equivalent=("BloodHound:AdminTo",))
def host004(s: Snapshot):
    hosts = with_data(s, "local_admins")
    if not hosts:
        return not_evaluated("Local group membership was not readable (needs local admin).")
    broad = _broad_local(s)
    hits = [where(h, broad[m["sid"]]) for h in hosts for m in h["local_admins"] if m.get("sid") in broad]
    return failed("%d host(s) give local admin to a broad group." % len(hits), hits) if hits \
        else passed("No broad group is a local administrator.")


@check("ADS-HOST-005", "Same domain principal is local admin on many hosts", CAT, Severity.MEDIUM,
       "A non-Tier 0 domain user or group that is a member of local Administrators on at least "
       "10 hosts (or half of the readable hosts). One compromise of it gives lateral movement "
       "to all of them. WARNING for review.",
       ["Split admin rights per tier and per host group; use LAPS for break-glass access."],
       needs=NEEDS, mitre=("T1021.002",), refs=("https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview",),
       sources=(SRC + ": NetLocalGroupGetMembers",),
       fp="Helpdesk or deployment groups are expected on workstations; confirm their scope.")
def host005(s: Snapshot):
    hosts = with_data(s, "local_admins")
    if not hosts:
        return not_evaluated("Local group membership was not readable (needs local admin).")
    from .attack import tier0_sids
    ok, broad, count, names = tier0_sids(s), _broad_local(s), {}, {}
    for h in hosts:
        for m in h["local_admins"]:
            sid = m.get("sid", "")
            if s.domain_sid and sid.startswith(s.domain_sid + "-") and sid not in ok and sid not in broad:
                count[sid] = count.get(sid, 0) + 1
                names[sid] = m.get("name") or sid
    limit = min(10, max(2, (len(hosts) + 1) // 2))
    hits = [(names[sid], "local admin on %d of %d hosts" % (n, len(hosts)))
            for sid, n in sorted(count.items(), key=lambda kv: -kv[1]) if n >= limit]
    return warning("%d principal(s) are local admin on many hosts." % len(hits), hits) if hits \
        else passed("No non-Tier 0 principal is local admin on many hosts.")


@check("ADS-HOST-006", "Tier 0 accounts logged on to lower-tier hosts", CAT, Severity.CRITICAL,
       "Tier 0 accounts (Domain Admins etc.) with a logon session on a server or workstation "
       "that is not a domain controller (NetWkstaUserEnum). Their credentials sit in LSASS of "
       "that host and anyone with local admin there can become Domain Admin.",
       ["Log Tier 0 accounts on to DCs and Tier 0 admin hosts (PAWs) only; enforce it with "
        "'Deny log on' user rights for Tier 0 groups on lower tiers.",
        "Add Tier 0 accounts to Protected Users."],
       needs=NEEDS, mitre=("T1003.001", "T1550"), refs=("https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model",),
       sources=(SRC + ": NetWkstaUserEnum",), equivalent=("BloodHound:HasSession",),
       detect="Event 4624 for Tier 0 accounts on non-Tier 0 hosts.")
def host006(s: Snapshot):
    hosts = with_data(s, "sessions")
    if not hosts:
        return not_evaluated("Logged-on users were not readable (needs local admin).")
    tier0 = tier0_accounts(s)
    hits = [where(h, "%s\\%s" % (x["domain"], x["user"])) for h in hosts if not h.get("is_dc")
            for x in h["sessions"] if x["user"].lower() in tier0]
    return failed("%d Tier 0 session(s) on lower-tier hosts." % len(hits), hits) if hits \
        else passed("No Tier 0 account is logged on outside the DCs.")


@check("ADS-HOST-007", "Services running as domain accounts", CAT, Severity.HIGH,
       "Windows services configured to start as a domain account store that password as an "
       "LSA secret on the host; local admins can recover it. FAIL when the account is Tier 0 "
       "(on any host except DCs); WARNING for other domain accounts.",
       ["Run services as gMSA or virtual accounts; never as a Tier 0 account.",
        "Rotate the password of every flagged account after moving the service."],
       needs=NEEDS, mitre=("T1003.004",), refs=("https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview",),
       sources=(SRC + ": remote registry Services\\*\\ObjectName",))
def host007(s: Snapshot):
    hosts = with_data(s, "services")
    if not hosts:
        return not_evaluated("Service configuration was not readable (remote registry).")
    tier0, gmsas = tier0_accounts(s), {g["sam"].lower() for g in s.gmsas}
    crit, other = [], []
    for h in hosts:
        for svc in h["services"]:
            sam = account_sam(svc["account"])
            if sam in gmsas or sam.endswith("$"):
                continue
            row = where(h, "%s runs as %s" % (svc["service"], svc["account"]))
            if sam in tier0 and not h.get("is_dc"):
                crit.append(row)
            else:
                other.append(row)
    if crit:
        return failed("%d service(s) run as Tier 0 accounts." % len(crit), crit + other)
    if other:
        return warning("%d service(s) run as domain user accounts." % len(other), other)
    return passed("No service runs as a domain user account.")


@check("ADS-HOST-008", "Print Spooler exposed (authentication coercion)", CAT, Severity.HIGH,
       "The spoolss named pipe answers remotely. Any domain user can make the host "
       "authenticate to an attacker (PrinterBug). FAIL on domain controllers and hosts with "
       "unconstrained delegation; WARNING on other servers. Workstations are not listed.",
       ["Disable the Print Spooler service on DCs and on servers that do not print."],
       needs=NEEDS, mitre=("T1187",), refs=("https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-print-spooler",),
       sources=(SRC + ": \\\\host\\pipe\\spoolss",),
       impact="Printing from or through that host stops.")
def host008(s: Snapshot):
    hosts = [h for h in reached(s) if h.get("pipes", {}).get("spoolss") is not None]
    if not hosts:
        return not_evaluated("Named pipes could not be tested.")
    crit = [where(h) for h in hosts if h["pipes"]["spoolss"] and (h.get("is_dc") or h.get("unconstrained"))]
    other = [where(h) for h in hosts if h["pipes"]["spoolss"] and h.get("role") == "Server"
             and not (h.get("is_dc") or h.get("unconstrained"))]
    if crit:
        return failed("Spooler is reachable on %d DC/unconstrained host(s)." % len(crit), crit + other)
    if other:
        return warning("Spooler is reachable on %d server(s)." % len(other), other)
    return passed("Spooler is not exposed on servers.")


@check("ADS-HOST-009", "WebClient running (HTTP coercion and relay)", CAT, Severity.MEDIUM,
       "The WebClient service answers on its named pipe. Coerced authentication then goes "
       "over HTTP, which can be relayed to LDAP or AD CS even where SMB signing is enforced.",
       ["Disable the WebClient service where WebDAV is not needed."],
       needs=NEEDS, mitre=("T1187", "T1557"), refs=(RELAY,),
       sources=(SRC + ": \\\\host\\pipe\\DAV RPC SERVICE",))
def host009(s: Snapshot):
    hosts = [h for h in reached(s) if h.get("pipes", {}).get("webclient") is not None]
    if not hosts:
        return not_evaluated("Named pipes could not be tested.")
    hits = [where(h) for h in hosts if h["pipes"]["webclient"]]
    return warning("WebClient is running on %d host(s)." % len(hits), hits) if hits \
        else passed("WebClient is not running on any reachable host.")


def _reg_check(s: Snapshot, test, note):
    hosts = with_data(s, "registry")
    if not hosts:
        return None, []
    return hosts, [where(h, note(h)) for h in hosts if test(h)]


@check("ADS-HOST-010", "WDigest stores clear-text passwords", CAT, Severity.CRITICAL,
       "UseLogonCredential = 1 under WDigest: LSASS keeps clear-text passwords of everyone "
       "who logs on.",
       ["Set UseLogonCredential to 0 by GPO and reboot or log users off."],
       needs=NEEDS, mitre=("T1003.001",), refs=("https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/credentials-protection-and-management",),
       sources=(SRC + ": remote registry",))
def host010(s: Snapshot):
    hosts, hits = _reg_check(s, lambda h: hreg(h, r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential") == 1,
                             lambda h: "UseLogonCredential=1")
    if hosts is None:
        return not_evaluated("Remote registry was not readable on any host.")
    return failed("%d host(s) keep clear-text passwords." % len(hits), hits) if hits else passed("WDigest is off.")


@check("ADS-HOST-011", "NTLMv1 / LM accepted on hosts", CAT, Severity.HIGH,
       "LmCompatibilityLevel below 3 lets the host send or accept LM/NTLMv1 responses, which "
       "can be cracked to the NT hash. Missing value is the OS default (3) and passes.",
       ["Set 'LAN Manager authentication level' to 5 after checking NTLMv1 use (ADS-READY-002)."],
       needs=NEEDS, mitre=("T1557.001",), refs=(RELAY,), sources=(SRC + ": remote registry",))
def host011(s: Snapshot):
    hosts, hits = _reg_check(s, lambda h: isinstance(hreg(h, REG_LSA + "LmCompatibilityLevel"), int)
                             and hreg(h, REG_LSA + "LmCompatibilityLevel") < 3,
                             lambda h: "LmCompatibilityLevel=%s" % hreg(h, REG_LSA + "LmCompatibilityLevel"))
    if hosts is None:
        return not_evaluated("Remote registry was not readable on any host.")
    return failed("%d host(s) allow NTLMv1/LM." % len(hits), hits) if hits else passed("No host allows NTLMv1.")


@check("ADS-HOST-012", "Remote UAC disabled for local accounts", CAT, Severity.MEDIUM,
       "LocalAccountTokenFilterPolicy = 1 gives local accounts full admin tokens over the "
       "network, so a shared local admin password or hash works for lateral movement.",
       ["Remove the value (default 0); deploy LAPS so local passwords are unique."],
       needs=NEEDS, mitre=("T1550.002",), refs=("https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction",),
       sources=(SRC + ": remote registry",))
def host012(s: Snapshot):
    hosts, hits = _reg_check(s, lambda h: hreg(h, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LocalAccountTokenFilterPolicy") == 1,
                             lambda h: "LocalAccountTokenFilterPolicy=1")
    if hosts is None:
        return not_evaluated("Remote registry was not readable on any host.")
    return failed("%d host(s) disable remote UAC." % len(hits), hits) if hits else passed("Remote UAC is on.")


@check("ADS-HOST-013", "AlwaysInstallElevated policy", CAT, Severity.HIGH,
       "AlwaysInstallElevated = 1 in the machine policy. If the user policy is set too, any "
       "user can install an MSI as SYSTEM.",
       ["Set 'Always install with elevated privileges' to Disabled in both machine and user policy."],
       needs=NEEDS, mitre=("T1548",), refs=("https://learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated",),
       sources=(SRC + ": remote registry",))
def host013(s: Snapshot):
    hosts, hits = _reg_check(s, lambda h: hreg(h, r"SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated") == 1,
                             lambda h: "AlwaysInstallElevated=1 (HKLM)")
    if hosts is None:
        return not_evaluated("Remote registry was not readable on any host.")
    return failed("%d host(s) have AlwaysInstallElevated." % len(hits), hits) if hits else passed("Not set anywhere.")


@check("ADS-HOST-014", "RDP without Network Level Authentication", CAT, Severity.MEDIUM,
       "Remote Desktop is enabled (fDenyTSConnections=0) and UserAuthentication=0, so the "
       "logon screen is exposed before authentication.",
       ["Require NLA: 'Require user authentication for remote connections by using NLA'."],
       needs=NEEDS, mitre=("T1021.001",), refs=("https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access",),
       sources=(SRC + ": remote registry",))
def host014(s: Snapshot):
    ts = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
    hosts, hits = _reg_check(s, lambda h: hreg(h, ts + "|fDenyTSConnections") == 0
                             and hreg(h, ts + r"\WinStations\RDP-Tcp|UserAuthentication") == 0,
                             lambda h: "RDP on, NLA off")
    if hosts is None:
        return not_evaluated("Remote registry was not readable on any host.")
    return failed("%d host(s) allow RDP without NLA." % len(hits), hits) if hits else passed("NLA is required.")


@check("ADS-HOST-015", "LSA protection and Credential Guard on servers", CAT, Severity.MEDIUM,
       "Servers where neither RunAsPPL nor Credential Guard (LsaCfgFlags) is enabled: "
       "credential dumping from LSASS needs only local admin.",
       ["Enable LSA protection (RunAsPPL) and, where hardware allows, Credential Guard."],
       needs=NEEDS, mitre=("T1003.001",), refs=("https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection",),
       sources=(SRC + ": remote registry",),
       impact="Unsigned LSA plug-ins (old smart-card or password-filter DLLs) stop loading.")
def host015(s: Snapshot):
    hosts, hits = _reg_check(s, lambda h: h.get("role") == "Server"
                             and hreg(h, REG_LSA + "RunAsPPL") not in (1, 2)
                             and hreg(h, REG_LSA + "LsaCfgFlags") not in (1, 2),
                             lambda h: "no RunAsPPL, no Credential Guard")
    if hosts is None:
        return not_evaluated("Remote registry was not readable on any host.")
    return warning("%d server(s) run LSASS unprotected." % len(hits), hits) if hits else passed("LSASS is protected on servers.")


@check("ADS-HOST-016", "LLMNR not disabled by policy", CAT, Severity.LOW,
       "EnableMulticast is not 0, so the host answers and sends LLMNR queries that attackers "
       "on the LAN can spoof to capture NTLM hashes.",
       ["Set 'Turn off multicast name resolution' to Enabled by GPO; disable NBT-NS as well."],
       needs=NEEDS, mitre=("T1557.001",), refs=(RELAY,), sources=(SRC + ": remote registry",))
def host016(s: Snapshot):
    hosts, hits = _reg_check(s, lambda h: hreg(h, r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient|EnableMulticast") != 0,
                             lambda h: "LLMNR on")
    if hosts is None:
        return not_evaluated("Remote registry was not readable on any host.")
    return warning("%d host(s) do not disable LLMNR." % len(hits), hits) if hits else passed("LLMNR is off.")


@check("ADS-HOST-017", "Host collection coverage", CAT, Severity.INFO,
       "How many targeted hosts answered and which readers were denied. Unreachable hosts are "
       "not evaluated by the other host checks.",
       ["Run from a DC that can reach all subnets; allow TCP 445 from the DC; start the "
        "RemoteRegistry service (Manual trigger start is enough) where registry data is missing."],
       needs=NEEDS, sources=(SRC,), refs=("https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/",))
def host017(s: Snapshot):
    if not s.hosts:
        return not_evaluated("No host was in scope.")
    missing = [(h["dns"], "; ".join("%s: %s" % kv for kv in h.get("errors", {}).items()))
               for h in s.hosts if h.get("errors")]
    total, ok = len(s.hosts), len(reached(s))
    text = "%d of %d host(s) reachable." % (ok, total)
    return warning(text + " %d with collection gaps." % len(missing), missing) if missing \
        else passed(text + " Every reader succeeded.")
