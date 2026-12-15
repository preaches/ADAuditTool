"""Synthetic domains for tests. HEALTHY must pass every check."""

from __future__ import annotations

import copy
import struct
import uuid

from adsentinel.checks.gpo import REQUIRED_AUDIT
from adsentinel.sd import (
    DS_CONTROL_ACCESS, DS_REPLICATION_GET_CHANGES, DS_REPLICATION_GET_CHANGES_ALL, GENERIC_ALL,
    Ace, SecurityDescriptor,
)
ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"

from adsentinel.snapshot import PRIVILEGED_GROUPS, Snapshot

NOW = 1_800_000_000.0
DAY = 86400.0
DOM = "S-1-5-21-111-222-333"


def sid_bin(sid: str) -> bytes:
    parts = sid.split("-")
    return (bytes([1, len(parts) - 3]) + int(parts[2]).to_bytes(6, "big")
            + b"".join(int(p).to_bytes(4, "little") for p in parts[3:]))


def ace_bin(ace_type: int, flags: int, mask: int, sid: str, obj: str | None = None,
            inh: str | None = None) -> bytes:
    body = struct.pack("<I", mask)
    if ace_type in (5, 6):
        oflags = (1 if obj else 0) | (2 if inh else 0)
        body += struct.pack("<I", oflags)
        if obj:
            body += uuid.UUID(obj).bytes_le
        if inh:
            body += uuid.UUID(inh).bytes_le
    body += sid_bin(sid)
    return struct.pack("<BBH", ace_type, flags, 4 + len(body)) + body


def sd_bin(owner: str, aces: list[bytes]) -> bytes:
    acl_body = b"".join(aces)
    acl = struct.pack("<BBHHH", 2, 0, 8 + len(acl_body), len(aces), 0) + acl_body
    owner_b, group_b = sid_bin(owner), sid_bin("S-1-5-32-544")
    off_owner, off_group, off_dacl = 20, 20 + len(owner_b), 20 + len(owner_b) + len(group_b)
    head = struct.pack("<BBHIIII", 1, 0, 0x8004, off_owner, off_group, 0, off_dacl)
    return head + owner_b + group_b + acl


def account(sam: str, rid: int, **extra) -> dict:
    rec = {
        "dn": "CN=%s,CN=Users,DC=corp,DC=local" % sam, "sam": sam, "sid": "%s-%d" % (DOM, rid),
        "uac": 0x200 | 0x100000, "enabled": True, "spn": [], "pwd_last_set": NOW - 30 * DAY,
        "last_logon": NOW - 2 * DAY, "admin_count": 0, "sid_history": [], "primary_group": 513,
        "delegate_to": [], "rbcd": False, "keycred_count": 0, "enc_types": 24,
        "secret_in_text": False, "created": "20200101000000.0Z", "is_computer": False,
    }
    rec.update(extra)
    rec["enabled"] = not rec["uac"] & 0x2
    return rec


def computer(sam: str, rid: int, **extra) -> dict:
    rec = account(sam + "$", rid, uac=0x1000, dns="%s.corp.local" % sam.lower(),
                  os="Windows Server 2022 Standard", os_version="10.0", is_dc=False,
                  is_rodc=False, laps_legacy=False, laps_windows=True, creator_sid="",
                  is_computer=True)
    rec["dn"] = "CN=%s,OU=Servers,DC=corp,DC=local" % sam
    rec.update(extra)
    rec["enabled"] = not rec["uac"] & 0x2
    return rec


def template(name: str, **extra) -> dict:
    sd = SecurityDescriptor(DOM + "-512", None, (
        Ace(0, 0, GENERIC_ALL, DOM + "-512"), Ace(0, 0, GENERIC_ALL, DOM + "-519"),
        Ace(5, 0, DS_CONTROL_ACCESS, DOM + "-513", ENROLL)), True)
    rec = {"cn": name, "name_flag": 0, "enroll_flag": 0, "ra_sigs": 0, "schema": 2,
           "key_size": 2048, "ekus": ["1.3.6.1.5.5.7.3.2"], "sd": sd}
    rec.update(extra)
    return rec


def healthy() -> Snapshot:
    da = account("da1", 1105, admin_count=1)
    krbtgt = account("krbtgt", 502, uac=0x202, pwd_last_set=NOW - 60 * DAY)
    admin = account("Administrator", 500, uac=0x202, admin_count=1, pwd_last_set=NOW - 10 * DAY)
    alice = account("alice", 1106, uac=0x200)
    dc1 = computer("DC1", 1001, uac=0x82000, is_dc=True, laps_windows=False)
    dc2 = computer("DC2", 1002, uac=0x82000, is_dc=True, laps_windows=False)
    srv = computer("SRV1", 1200)
    groups = {name: {"sid": "%s-%s" % (DOM, ident) if kind == "rid" else ident,
                     "dn": "CN=%s,CN=Users,DC=corp,DC=local" % name, "members": [], "exists": True}
              for name, (kind, ident) in PRIVILEGED_GROUPS.items()}
    groups["Domain Admins"]["members"] = [da, admin]
    groups["Protected Users"]["members"] = [da]
    root = SecurityDescriptor("S-1-5-32-544", None, (
        Ace(0, 0, GENERIC_ALL, "S-1-5-18"),
        Ace(5, 0, DS_CONTROL_ACCESS, "S-1-5-32-544", DS_REPLICATION_GET_CHANGES),
        Ace(5, 0, DS_CONTROL_ACCESS, "S-1-5-32-544", DS_REPLICATION_GET_CHANGES_ALL),
        Ace(5, 0, DS_CONTROL_ACCESS, DOM + "-516", DS_REPLICATION_GET_CHANGES_ALL),
        Ace(5, 0, DS_CONTROL_ACCESS, DOM + "-516", DS_REPLICATION_GET_CHANGES),
    ), True)
    holder = SecurityDescriptor(DOM + "-512", None, (
        Ace(0, 0, GENERIC_ALL, "S-1-5-18"), Ace(0, 0, GENERIC_ALL, DOM + "-512"),
        Ace(0, 0, 0x20094, "S-1-1-0"),), True)
    reg = {
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|LmCompatibilityLevel": 5,
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|NoLMHash": 1,
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL": 1,
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|RestrictAnonymous": 1,
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|RestrictAnonymousSAM": 1,
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|EveryoneIncludesAnonymous": 0,
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|Security Packages": ["kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u"],
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|Authentication Packages": ["msv1_0"],
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|Notification Packages": ["scecli"],
        r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential": 0,
        r"HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters|LDAPServerIntegrity": 2,
        r"HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters|LdapEnforceChannelBinding": 2,
        r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|RequireSecuritySignature": 1,
        r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|SMB1": 0,
        r"HKLM\SYSTEM\CurrentControlSet\Services\Spooler|Start": 4,
        r"HKLM\SYSTEM\CurrentControlSet\Services\Kdc|StrongCertificateBindingEnforcement": 2,
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient|EnableMulticast": 0,
    }
    return Snapshot(
        collected_at=NOW, server="DC1",
        domain={"dn": "DC=corp,DC=local", "sid": DOM, "behavior": 7, "maq": 0,
                "min_pwd_length": 14, "pwd_history": 24, "pwd_properties": 1,
                "lockout_threshold": 5, "lockout_duration_min": 15, "max_pwd_age_days": 90.0},
        users=[da, krbtgt, admin, alice], computers=[dc1, dc2, srv], groups=groups, trusts=[],
        sds={"Domain root": root, "AdminSDHolder": holder},
        sd_names={"Domain root": "DC=corp,DC=local"}, schema_attributes=["msLAPS-Password"],
        config={"dsheuristics": "", "recycle_bin": True}, registry=reg, sysvol=[], audit_policies=[{"gpo": "{AUD}", "path": "audit.csv", "settings": {g: 3 for g in REQUIRED_AUDIT}}], unavailable={},
        psos=[],
        **v2_datasets(da, dc1, srv),
        pki={"templates": [template("User")],
             "cas": [{"cn": "CORP-CA", "dns": "ca.corp.local", "templates": ["User"],
                      "sd": SecurityDescriptor(DOM + "-512", None, (
                          Ace(0, 0, GENERIC_ALL, DOM + "-512"),), True)}]},
    )


def fresh() -> Snapshot:
    return copy.deepcopy(healthy())


def user(snap: Snapshot, sam: str) -> dict:
    return next(u for u in snap.users if u["sam"] == sam)


def comp(snap: Snapshot, sam: str) -> dict:
    return next(c for c in snap.computers if c["sam"] == sam + "$")


GPO_DEFAULT = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
APPLY_GPO = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"
USER_CHANGE_PASSWORD = "ab721a53-1e2f-11d0-9819-00aa0040529b"
CA_SECURITY = sd_bin(DOM + "-512", [ace_bin(0, 0, 0x3, DOM + "-512"), ace_bin(0, 0, 0x3, "S-1-5-32-544"),
                                     ace_bin(0, 0, 0x300, "S-1-5-11")]).hex()
HOST_REG = {
    r"SYSTEM\CurrentControlSet\Control\Lsa|LmCompatibilityLevel": 5,
    r"SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL": 1,
    r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential": 0,
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LocalAccountTokenFilterPolicy": None,
    r"SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated": None,
    r"SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections": 0,
    r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp|UserAuthentication": 1,
    r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient|EnableMulticast": 0,
}


def host(name: str, role: str = "Server", **extra) -> dict:
    rec = {"name": name, "dns": "%s.corp.local" % name.lower(), "os": "Windows Server 2022 Standard",
           "role": role, "is_dc": role == "Domain controller", "unconstrained": False,
           "reachable": True, "errors": {},
           "smb": {"signing_required": True, "signing_enabled": True, "dialect": "3.0.2", "smb1": False},
           "shares": [{"name": "Data", "type": 0, "path": "D:\\Data", "acl_read": True, "exposure": []}],
           "local_admins": [{"sid": "S-1-5-21-9-9-9-500", "name": name + "\\Administrator", "usage": 1},
                            {"sid": DOM + "-512", "name": "CORP\\Domain Admins", "usage": 2}],
           "sessions": [{"domain": "CORP", "user": "alice"}],
           "registry": dict(HOST_REG), "services": [],
           "pipes": {"spoolss": False, "webclient": False}, "ca": None}
    rec.update(extra)
    return rec


def v2_datasets(da: dict, dc1: dict, srv: dict) -> dict:
    t0_sd = SecurityDescriptor(DOM + "-512", None, (
        Ace(0, 0, GENERIC_ALL, "S-1-5-18"), Ace(0, 0, GENERIC_ALL, DOM + "-512"),
        Ace(5, 0, DS_CONTROL_ACCESS, "S-1-1-0", USER_CHANGE_PASSWORD), Ace(0, 0, 0x20094, "S-1-5-11")), True)
    ou_sd = SecurityDescriptor(DOM + "-512", None, (
        Ace(0, 0, GENERIC_ALL, DOM + "-512"), Ace(0, 0, 0x20094, "S-1-5-11")), True)
    gpo_sd = SecurityDescriptor(DOM + "-512", None, (
        Ace(0, 0, GENERIC_ALL, DOM + "-512"), Ace(0, 0, GENERIC_ALL, "S-1-5-18"),
        Ace(5, 0, DS_CONTROL_ACCESS, "S-1-5-11", APPLY_GPO), Ace(0, 0, 0x20094, "S-1-5-11")), True)
    gmsa_sd = SecurityDescriptor("S-1-5-32-544", None, (Ace(0, 0, 0xF01FF, srv["sid"]),), True)
    return {
        "extra_groups": {
            "Pre-Windows 2000 Compatible Access": {"dn": "CN=Pre-Windows 2000 Compatible Access,CN=Builtin,DC=corp,DC=local",
                                                   "members": [], "exists": True},
            "DnsAdmins": {"dn": "CN=DnsAdmins,CN=Users,DC=corp,DC=local", "members": [], "exists": True}},
        "gmsas": [{"dn": "CN=gmsaWeb,CN=Managed Service Accounts,DC=corp,DC=local", "sam": "gmsaWeb$",
                   "sid": DOM + "-1500", "readers": gmsa_sd}],
        "ous": [{"dn": "OU=Servers,DC=corp,DC=local", "links": [{"guid": "{GPO-SRV}", "disabled": False, "enforced": False}],
                 "sd": ou_sd}],
        "gpos": [{"guid": GPO_DEFAULT, "name": "Default Domain Policy", "dn": "CN=%s,CN=Policies,CN=System,DC=corp,DC=local" % GPO_DEFAULT,
                  "flags": 0, "sd": gpo_sd},
                 {"guid": "{GPO-SRV}", "name": "Server baseline", "dn": "CN={GPO-SRV},CN=Policies,CN=System,DC=corp,DC=local",
                  "flags": 0, "sd": gpo_sd}],
        "gpo_links": {"domain": [{"guid": GPO_DEFAULT, "disabled": False, "enforced": False}],
                      "dc_ou": [{"guid": "{AUD}", "disabled": False, "enforced": False}]},
        "object_sds": {da["dn"]: {"kind": "tier0", "sd": t0_sd}, dc1["dn"]: {"kind": "dc", "sd": t0_sd}},
        "group_changes": [{"group": "Domain Admins", "member": da["dn"], "added": NOW - 200 * DAY, "removed": None}],
        "userpassword_accounts": [], "oid_links": [],
        "hosts": [host("DC1", "Domain controller", sessions=[{"domain": "CORP", "user": "da1"}]), host("SRV1")],
        "host_scan": {"identity": "CORP\\auditor", "targets": 2, "reachable": 2, "seconds": 1.0, "scope": "all"},
        "tls": [{"host": "dc1.corp.local", "port": 636, "service": "LDAPS", "tls": True, "overall": "compliant",
                 "issues": [], "versions": ["TLS 1.2", "TLS 1.3"]}],
        "passwords": {"groups": [], "empty": [], "accounts": 4, "source": "fixture"},
        "events": {"days": 7, "errors": {}, "ldap": {"clients": [], "daily_simple": 0, "daily_unsigned": 0},
                   "ntlmv1": [], "rc4": []},
        "ca_config": [{"host": "ca.corp.local", "ca": "CORP-CA", "interface_flags": 0x641,
                       "security": CA_SECURITY, "edit_flags": 0x11014E, "disabled_extensions": []}],
        "web_enrollment": [],
    }
