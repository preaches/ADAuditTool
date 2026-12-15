"""Every check passes on the healthy domain and triggers on its own mutation."""

import unittest

from adsentinel.checks import all_checks
from adsentinel.core import Status
from adsentinel.sd import (
    DS_CONTROL_ACCESS, DS_REPLICATION_GET_CHANGES, DS_REPLICATION_GET_CHANGES_ALL, GENERIC_ALL,
    Ace,
)
from tests.helpers import (
    CA_SECURITY, DAY, DOM, ENROLL, NOW, account, ace_bin, comp, computer, fresh, host, sd_bin, template, user,
)

LSA = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|"
NTDS = r"HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters|"
SMB = r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|"


def sds_add(snap, label, ace):
    sd = snap.sds[label]
    snap.sds[label] = type(sd)(sd.owner, sd.group, sd.aces + (ace,), sd.has_dacl)


def sds_owner(snap, label, owner):
    sd = snap.sds[label]
    snap.sds[label] = type(sd)(owner, sd.group, sd.aces, sd.has_dacl)


def set_uac(rec, add=0, remove=0):
    rec["uac"] = (rec["uac"] | add) & ~remove
    rec["enabled"] = not rec["uac"] & 2


def m_krb001(s): user(s, "da1")["spn"] = ["MSSQLSvc/db.corp.local"]
def m_krb002(s): s.users.append(account("svc", 1300, spn=["HTTP/x"], pwd_last_set=NOW - 500 * DAY))
def m_krb003(s): set_uac(user(s, "alice"), add=0x400000)
def m_krb004(s): set_uac(comp(s, "SRV1"), add=0x80000)
def m_krb005(s): comp(s, "SRV1")["delegate_to"] = ["cifs/dc1.corp.local/corp.local"]
def m_krb006(s): comp(s, "DC1")["rbcd"] = True
def m_krb007(s): set_uac(user(s, "alice"), add=0x200000)
def m_krb008(s): user(s, "krbtgt")["pwd_last_set"] = NOW - 400 * DAY
def m_krb009(s): comp(s, "DC1")["keycred_count"] = 1
def m_krb010(s): s.users.append(account("svc", 1300, spn=["HTTP/x"], enc_types=0))
def m_acc001(s): set_uac(user(s, "alice"), add=0x20)
def m_acc002(s): set_uac(user(s, "da1"), add=0x10000)
def m_acc003(s): user(s, "alice")["last_logon"] = None
def m_acc004(s): comp(s, "SRV1")["pwd_last_set"] = NOW - 200 * DAY
def m_acc005(s): user(s, "alice")["sid_history"] = [DOM + "-512"]
def m_acc006(s): user(s, "alice")["secret_in_text"] = True
def m_acc007(s): set_uac(user(s, "da1"), remove=0x100000)
def m_acc008(s): user(s, "alice")["admin_count"] = 1
def m_acc009(s): s.groups["Protected Users"]["members"] = []
def m_acc010(s): user(s, "alice")["primary_group"] = 512
def m_acc011(s):
    a = user(s, "Administrator")
    set_uac(a, remove=0x2)
    a["pwd_last_set"] = NOW - 800 * DAY
def m_priv001(s):
    s.groups["Domain Admins"]["members"] = [account("a%d" % i, 2000 + i) for i in range(6)]
def m_priv002(s): s.groups["Schema Admins"]["members"] = [user(s, "alice")]
def m_priv003(s): s.groups["Backup Operators"]["members"] = [user(s, "alice")]
def m_priv004(s): s.groups["Administrators"]["members"] = [comp(s, "SRV1")]
def m_priv005(s):
    gone = account("old", 2100, uac=0x202)
    s.groups["Domain Admins"]["members"].append(gone)
def m_dom001(s): s.domain["maq"] = 10
def m_dom002(s): s.domain["behavior"] = 4
def m_dom003(s): comp(s, "DC1")["os"] = "Windows Server 2012 R2 Standard"
def m_dom004(s): s.domain["min_pwd_length"] = 8
def m_dom005(s): s.domain["lockout_threshold"] = 0
def m_dom006(s): s.domain["pwd_properties"] = 0
def m_dom007(s): s.config["recycle_bin"] = False
def m_dom008(s): s.config["dsheuristics"] = "0000002"
def m_dom009(s): s.computers = [c for c in s.computers if c["sam"] != "DC2$"]
def m_dom010(s): s.psos = [{"cn": "Svc", "min_length": 8, "complexity": True, "reversible": False, "lockout_threshold": 5, "precedence": 1, "applies_to": 2}]
def m_laps(s): s.schema_attributes = []
def m_trust001(s): s.trusts = [{"partner": "ext.local", "type": 2, "direction": 3, "attributes": 0}]
def m_trust002(s): s.trusts = [{"partner": "x.local", "type": 2, "direction": 3, "attributes": 0x804}]
def m_trust003(s): s.trusts = [{"partner": "x.local", "type": 2, "direction": 3, "attributes": 0x8c}]
def m_trust004(s): s.trusts = [{"partner": "x.local", "type": 2, "direction": 3, "attributes": 0x8}]
def m_acl001(s):
    alice = user(s, "alice")["sid"]
    sds_add(s, "Domain root", Ace(5, 0, DS_CONTROL_ACCESS, alice, DS_REPLICATION_GET_CHANGES))
    sds_add(s, "Domain root", Ace(5, 0, DS_CONTROL_ACCESS, alice, DS_REPLICATION_GET_CHANGES_ALL))
def m_acl002(s): sds_add(s, "AdminSDHolder", Ace(0, 0, GENERIC_ALL, user(s, "alice")["sid"]))
def m_acl003(s): sds_owner(s, "AdminSDHolder", user(s, "alice")["sid"])
def m_dc(key, value):
    return lambda s: s.registry.__setitem__(key, value)
def publish(s, t):
    s.pki["templates"].append(t)
    s.pki["cas"][0]["templates"].append(t["cn"])
def m_pki001(s): publish(s, template("ESC1", name_flag=1))
def m_pki002(s): publish(s, template("ESC2", ekus=[]))
def m_pki003(s): publish(s, template("ESC3", ekus=["1.3.6.1.4.1.311.20.2.1"]))
def m_pki004(s):
    t = s.pki["templates"][0]
    t["sd"] = type(t["sd"])(t["sd"].owner, None, t["sd"].aces + (Ace(0, 0, GENERIC_ALL, user(s, "alice")["sid"]),), True)
def m_pki005(s):
    ca = s.pki["cas"][0]
    ca["sd"] = type(ca["sd"])(ca["sd"].owner, None, ca["sd"].aces + (Ace(0, 0, 0x40000, user(s, "alice")["sid"]),), True)
def m_pki006(s): s.pki["templates"][0]["enroll_flag"] = 0x80000
def m_pki007(s): publish(s, template("ESC15", schema=1, name_flag=1, ekus=["1.3.6.1.5.5.7.3.1"]))
def m_pki008(s): s.pki["templates"][0]["key_size"] = 1024
def m_gpo001(s): s.sysvol = [{"kind": "gpp-cpassword", "path": "x\\Groups.xml", "line": 3}]
def link_a(s): s.gpo_links["domain"].append({"guid": "{A}", "disabled": False, "enforced": False})
def m_gpo003(s):
    link_a(s)
    s.gpo_templates = [{"gpo": "{A}", "path": "p", "system_access": {}, "registry": {}, "rights": {"SeDebugPrivilege": ["S-1-5-32-544", "S-1-1-0"]}}]
def m_gpo004(s):
    link_a(s)
    s.gpo_templates = [{"gpo": "{A}", "path": "p", "system_access": {"ClearTextPassword": "1"}, "registry": {}, "rights": {}}]
def m_gpo005(s): s.audit_policies = []
def m_gpo002(s): s.sysvol = [{"kind": "script-credential", "path": "x\\a.bat", "line": 1}]

CASES = {
    "ADS-KRB-001": (m_krb001, Status.FAIL), "ADS-KRB-002": (m_krb002, Status.WARNING),
    "ADS-KRB-003": (m_krb003, Status.FAIL), "ADS-KRB-004": (m_krb004, Status.FAIL),
    "ADS-KRB-005": (m_krb005, Status.FAIL), "ADS-KRB-006": (m_krb006, Status.FAIL),
    "ADS-KRB-007": (m_krb007, Status.FAIL), "ADS-KRB-008": (m_krb008, Status.FAIL),
    "ADS-KRB-009": (m_krb009, Status.FAIL), "ADS-KRB-010": (m_krb010, Status.WARNING),
    "ADS-ACC-001": (m_acc001, Status.FAIL), "ADS-ACC-002": (m_acc002, Status.FAIL),
    "ADS-ACC-003": (m_acc003, Status.WARNING), "ADS-ACC-004": (m_acc004, Status.WARNING),
    "ADS-ACC-005": (m_acc005, Status.FAIL), "ADS-ACC-006": (m_acc006, Status.FAIL),
    "ADS-ACC-007": (m_acc007, Status.WARNING), "ADS-ACC-008": (m_acc008, Status.WARNING),
    "ADS-ACC-009": (m_acc009, Status.WARNING), "ADS-ACC-010": (m_acc010, Status.FAIL),
    "ADS-ACC-011": (m_acc011, Status.WARNING),
    "ADS-PRIV-001": (m_priv001, Status.WARNING), "ADS-PRIV-002": (m_priv002, Status.WARNING),
    "ADS-PRIV-003": (m_priv003, Status.WARNING), "ADS-PRIV-004": (m_priv004, Status.FAIL),
    "ADS-PRIV-005": (m_priv005, Status.WARNING),
    "ADS-DOM-001": (m_dom001, Status.FAIL), "ADS-DOM-002": (m_dom002, Status.FAIL),
    "ADS-DOM-003": (m_dom003, Status.FAIL), "ADS-DOM-004": (m_dom004, Status.FAIL),
    "ADS-DOM-005": (m_dom005, Status.FAIL), "ADS-DOM-006": (m_dom006, Status.FAIL),
    "ADS-DOM-007": (m_dom007, Status.WARNING), "ADS-DOM-008": (m_dom008, Status.FAIL),
    "ADS-DOM-009": (m_dom009, Status.WARNING), "ADS-DOM-010": (m_dom010, Status.WARNING), "ADS-LAPS-001": (m_laps, Status.FAIL),
    "ADS-TRUST-001": (m_trust001, Status.FAIL), "ADS-TRUST-002": (m_trust002, Status.FAIL),
    "ADS-TRUST-003": (m_trust003, Status.WARNING), "ADS-TRUST-004": (m_trust004, Status.WARNING),
    "ADS-ACL-001": (m_acl001, Status.FAIL), "ADS-ACL-002": (m_acl002, Status.FAIL),
    "ADS-ACL-003": (m_acl003, Status.FAIL),
    "ADS-DC-001": (m_dc(LSA + "LmCompatibilityLevel", 1), Status.FAIL),
    "ADS-DC-002": (m_dc(LSA + "NoLMHash", 0), Status.FAIL),
    "ADS-DC-003": (m_dc(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential", 1), Status.FAIL),
    "ADS-DC-004": (m_dc(LSA + "RunAsPPL", None), Status.WARNING),
    "ADS-DC-005": (m_dc(NTDS + "LDAPServerIntegrity", 1), Status.FAIL),
    "ADS-DC-006": (m_dc(NTDS + "LdapEnforceChannelBinding", 0), Status.FAIL),
    "ADS-DC-007": (m_dc(r"HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|FullSecureChannelProtection", 0), Status.FAIL),
    "ADS-DC-008": (m_dc(SMB + "RequireSecuritySignature", 0), Status.FAIL),
    "ADS-DC-009": (m_dc(SMB + "SMB1", 1), Status.FAIL),
    "ADS-DC-010": (m_dc(LSA + "RestrictAnonymousSAM", 0), Status.FAIL),
    "ADS-DC-011": (m_dc(r"HKLM\SYSTEM\CurrentControlSet\Services\Spooler|Start", 2), Status.FAIL),
    "ADS-DC-012": (m_dc(r"HKLM\SYSTEM\CurrentControlSet\Services\Kdc|StrongCertificateBindingEnforcement", 1), Status.WARNING),
    "ADS-DC-013": (m_dc(LSA + "DsrmAdminLogonBehavior", 2), Status.FAIL),
    "ADS-DC-014": (m_dc(LSA + "Notification Packages", ["scecli", "evilfilter"]), Status.WARNING),
    "ADS-DC-015": (m_dc(r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient|EnableMulticast", None), Status.WARNING),
    "ADS-PKI-001": (m_pki001, Status.FAIL), "ADS-PKI-002": (m_pki002, Status.FAIL),
    "ADS-PKI-003": (m_pki003, Status.FAIL), "ADS-PKI-004": (m_pki004, Status.FAIL),
    "ADS-PKI-005": (m_pki005, Status.FAIL), "ADS-PKI-006": (m_pki006, Status.WARNING),
    "ADS-PKI-007": (m_pki007, Status.WARNING), "ADS-PKI-008": (m_pki008, Status.WARNING),
    "ADS-GPO-001": (m_gpo001, Status.FAIL), "ADS-GPO-002": (m_gpo002, Status.FAIL), "ADS-GPO-003": (m_gpo003, Status.FAIL), "ADS-GPO-004": (m_gpo004, Status.FAIL), "ADS-GPO-005": (m_gpo005, Status.WARNING),
}


# ---- v1.0 attack-vector checks ------------------------------------------------------
ALICE = DOM + "-1106"
def h(s, name): return next(x for x in s.hosts if x["name"] == name)
def obj_add(s, kind, ace):
    dn = next(d for d, v in s.object_sds.items() if v["kind"] == kind)
    sd = s.object_sds[dn]["sd"]
    s.object_sds[dn]["sd"] = type(sd)(sd.owner, sd.group, sd.aces + (ace,), sd.has_dacl)
def ou_add(s, ace):
    sd = s.ous[0]["sd"]
    s.ous[0]["sd"] = type(sd)(sd.owner, sd.group, sd.aces + (ace,), sd.has_dacl)
def m_acc012(s): s.users.append(account("Guest", 501, uac=0x200))
def m_acc013(s): s.userpassword_accounts = ["legacyunix"]
def m_acc014(s): s.computers.append(computer("PRE2K", 1300, uac=0x1020, last_logon=None))
def m_priv006(s): s.extra_groups["Pre-Windows 2000 Compatible Access"]["members"] = ["CN=S-1-1-0,CN=ForeignSecurityPrincipals,DC=corp,DC=local"]
def m_priv007(s): s.extra_groups["DnsAdmins"]["members"] = ["CN=alice,CN=Users,DC=corp,DC=local"]
def m_priv008(s): s.group_changes.append({"group": "Domain Admins", "member": "CN=alice,CN=Users,DC=corp,DC=local", "added": NOW - 3 * DAY, "removed": None})
def m_acl004(s):
    g = s.gpos[0]
    g["sd"] = type(g["sd"])(g["sd"].owner, None, g["sd"].aces + (Ace(0, 0, 0x40000, ALICE),), True)
def m_acl005(s): obj_add(s, "tier0", Ace(5, 0, DS_CONTROL_ACCESS, ALICE, "00299570-246d-11d0-a768-00aa006d1d14"))
def m_acl006(s): obj_add(s, "dc", Ace(5, 0, 0x20, ALICE, "5b47d60f-6090-40b2-9f37-2a4de88f3063"))
def m_acl007(s):
    ou_add(s, Ace(5, 0, 0x1, ALICE, "0feb936f-47b3-49f2-9386-1dedc2c23765"))
    comp(s, "DC1")["os"] = "Windows Server 2025 Datacenter"
def m_acl008(s): ou_add(s, Ace(0, 0, GENERIC_ALL, DOM + "-513"))
def m_krb011(s):
    g = s.gmsas[0]
    g["readers"] = type(g["readers"])(g["readers"].owner, None, g["readers"].aces + (Ace(0, 0, 0xF01FF, DOM + "-515"),), True)
def m_dom011(s): s.config["dsheuristics"] = "000000000100000f"
def m_comp001(s): s.computers.append(computer("OLDPC", 1301, os="Windows 7 Professional", last_logon=NOW - 5 * DAY))
def m_pki009(s): s.ca_config[0]["edit_flags"] = 0x15014E
def m_pki010(s): s.ca_config[0]["security"] = sd_bin(DOM + "-512", [ace_bin(0, 0, 0x1, ALICE)]).hex()
def m_pki011(s): s.ca_config[0]["interface_flags"] = 0x441
def m_pki012(s): s.ca_config[0]["disabled_extensions"] = ["1.3.6.1.4.1.311.25.2"]
def m_pki013(s): s.web_enrollment = [{"host": "ca.corp.local", "scheme": "http", "status": 401, "ntlm": True}]
def m_pki014(s):
    s.oid_links = [{"oid": "1.3.6.1.4.1.311.21.8.1.2", "name": "HighAssurance", "group": "CN=T0Admins,DC=corp,DC=local"}]
    s.pki["templates"][0]["policies"] = ["1.3.6.1.4.1.311.21.8.1.2"]
def m_host001(s): h(s, "SRV1")["smb"]["signing_required"] = False
def m_host002(s): h(s, "SRV1")["smb"]["smb1"] = True
def m_host003(s): h(s, "SRV1")["shares"][0]["exposure"] = [{"principal": "Everyone", "access": "full", "severity": "Critical", "note": ""}]
def m_host004(s): h(s, "SRV1")["local_admins"].append({"sid": DOM + "-513", "name": "CORP\\Domain Users", "usage": 2})
def m_host005(s):
    for x in s.hosts:
        x["local_admins"].append({"sid": DOM + "-1400", "name": "CORP\\helpdesk", "usage": 2})
def m_host006(s): h(s, "SRV1")["sessions"].append({"domain": "CORP", "user": "da1"})
def m_host007(s): h(s, "SRV1")["services"] = [{"service": "SQLAgent", "account": "CORP\\da1", "start": 2}]
def m_host008(s): h(s, "DC1")["pipes"]["spoolss"] = True
def m_host009(s): h(s, "SRV1")["pipes"]["webclient"] = True
def m_reg(key, value):
    return lambda s: h(s, "SRV1")["registry"].__setitem__(key, value)
def m_host017(s): s.hosts.append(host("OFF1", reachable=False, errors={"network": "TCP 445 not reachable"}))
def m_net001(s): s.tls[0]["versions"].append("TLS 1.0")
def m_net002(s): s.tls[0]["overall"] = "non-compliant"; s.tls[0]["issues"] = ["TLS 1.2: TLS_RSA_WITH_3DES_EDE_CBC_SHA"]
def m_pwd001(s): s.passwords["groups"] = [{"label": "SP-001", "members": ["alice", "bob"], "empty": False}]
def m_pwd002(s): s.passwords["empty"] = ["alice"]
def m_pwd003(s): s.passwords["groups"] = [{"label": "SP-001", "members": ["alice", "da1"], "empty": False}]
def m_ready001(s): s.events["ldap"]["clients"] = [{"client": "10.0.0.5", "account": "CORP\\scanner", "kind": "simple bind without TLS", "count": 4}]
def m_ready002(s): s.events["ntlmv1"] = [{"account": "CORP\\alice", "source": "OLDPC", "count": 2}]
def m_ready003(s): s.events["rc4"] = [{"account": "alice", "service": "svc_sql", "client": "10.0.0.7", "etype": "0x17", "count": 9}]
def m_path001(s): sds_add(s, "AdminSDHolder", Ace(0, 0, GENERIC_ALL, DOM + "-513"))

HR = "SYSTEM\\CurrentControlSet\\Control\\"
CASES.update({
    "ADS-ACC-012": (m_acc012, Status.FAIL), "ADS-ACC-013": (m_acc013, Status.FAIL),
    "ADS-ACC-014": (m_acc014, Status.FAIL), "ADS-PRIV-006": (m_priv006, Status.FAIL),
    "ADS-PRIV-007": (m_priv007, Status.WARNING), "ADS-PRIV-008": (m_priv008, Status.WARNING),
    "ADS-ACL-004": (m_acl004, Status.FAIL), "ADS-ACL-005": (m_acl005, Status.FAIL),
    "ADS-ACL-006": (m_acl006, Status.FAIL), "ADS-ACL-007": (m_acl007, Status.FAIL),
    "ADS-ACL-008": (m_acl008, Status.FAIL), "ADS-KRB-011": (m_krb011, Status.FAIL),
    "ADS-DOM-011": (m_dom011, Status.FAIL), "ADS-COMP-001": (m_comp001, Status.FAIL),
    "ADS-PKI-009": (m_pki009, Status.FAIL), "ADS-PKI-010": (m_pki010, Status.FAIL),
    "ADS-PKI-011": (m_pki011, Status.FAIL), "ADS-PKI-012": (m_pki012, Status.FAIL),
    "ADS-PKI-013": (m_pki013, Status.FAIL), "ADS-PKI-014": (m_pki014, Status.FAIL),
    "ADS-HOST-001": (m_host001, Status.FAIL), "ADS-HOST-002": (m_host002, Status.FAIL),
    "ADS-HOST-003": (m_host003, Status.FAIL), "ADS-HOST-004": (m_host004, Status.FAIL),
    "ADS-HOST-005": (m_host005, Status.WARNING), "ADS-HOST-006": (m_host006, Status.FAIL),
    "ADS-HOST-007": (m_host007, Status.FAIL), "ADS-HOST-008": (m_host008, Status.FAIL),
    "ADS-HOST-009": (m_host009, Status.WARNING),
    "ADS-HOST-010": (m_reg(HR + "SecurityProviders\\WDigest|UseLogonCredential", 1), Status.FAIL),
    "ADS-HOST-011": (m_reg(HR + "Lsa|LmCompatibilityLevel", 1), Status.FAIL),
    "ADS-HOST-012": (m_reg("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System|LocalAccountTokenFilterPolicy", 1), Status.FAIL),
    "ADS-HOST-013": (m_reg("SOFTWARE\\Policies\\Microsoft\\Windows\\Installer|AlwaysInstallElevated", 1), Status.FAIL),
    "ADS-HOST-014": (m_reg(HR + "Terminal Server\\WinStations\\RDP-Tcp|UserAuthentication", 0), Status.FAIL),
    "ADS-HOST-015": (m_reg(HR + "Lsa|RunAsPPL", 0), Status.WARNING),
    "ADS-HOST-016": (m_reg("SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient|EnableMulticast", None), Status.WARNING),
    "ADS-HOST-017": (m_host017, Status.WARNING),
    "ADS-NET-001": (m_net001, Status.FAIL), "ADS-NET-002": (m_net002, Status.WARNING),
    "ADS-PWD-001": (m_pwd001, Status.FAIL), "ADS-PWD-002": (m_pwd002, Status.FAIL),
    "ADS-PWD-003": (m_pwd003, Status.FAIL),
    "ADS-READY-001": (m_ready001, Status.FAIL), "ADS-READY-002": (m_ready002, Status.FAIL),
    "ADS-READY-003": (m_ready003, Status.WARNING), "ADS-PATH-001": (m_path001, Status.FAIL),
})


def status_of(check, snap):
    return check.run(snap)[0]


class CheckTests(unittest.TestCase):
    def test_every_check_has_a_case(self) -> None:
        self.assertEqual({c.id for c in all_checks()}, set(CASES))

    def test_healthy_domain_passes_everything(self) -> None:
        for check in all_checks():
            with self.subTest(check=check.id):
                finding = status_of(check, fresh())
                self.assertEqual(finding.status, Status.PASS, finding.explanation)

    def test_each_check_triggers_on_its_mutation(self) -> None:
        for check in all_checks():
            mutate, expected = CASES[check.id]
            with self.subTest(check=check.id):
                snap = fresh()
                mutate(snap)
                finding = status_of(check, snap)
                self.assertEqual(finding.status, expected, finding.explanation)

    def test_missing_dataset_is_not_evaluated_not_pass(self) -> None:
        snap = fresh()
        snap.unavailable["users"] = "denied"
        check = next(c for c in all_checks() if c.id == "ADS-KRB-003")
        self.assertEqual(status_of(check, snap).status, Status.NOT_EVALUATED)

    def test_broken_check_is_isolated_as_error(self) -> None:
        snap = fresh()
        del snap.domain["maq"]
        check = next(c for c in all_checks() if c.id == "ADS-DOM-001")
        self.assertEqual(status_of(check, snap).status, Status.ERROR)

    def test_protocol_transition_only_is_a_warning(self) -> None:
        snap = fresh()
        srv = comp(snap, "SRV1")
        srv["delegate_to"] = ["cifs/fileserver.corp.local"]
        set_uac(srv, add=0x1000000)
        check = next(c for c in all_checks() if c.id == "ADS-KRB-005")
        self.assertEqual(status_of(check, snap).status, Status.WARNING)

    def test_partial_replication_rights_warn(self) -> None:
        snap = fresh()
        sds_add(snap, "Domain root", Ace(5, 0, DS_CONTROL_ACCESS, user(snap, "alice")["sid"],
                                         DS_REPLICATION_GET_CHANGES_ALL))
        check = next(c for c in all_checks() if c.id == "ADS-ACL-001")
        self.assertEqual(status_of(check, snap).status, Status.WARNING)

    def test_inherit_only_ace_is_ignored(self) -> None:
        snap = fresh()
        sds_add(snap, "AdminSDHolder", Ace(0, 0x08, GENERIC_ALL, user(snap, "alice")["sid"]))
        check = next(c for c in all_checks() if c.id == "ADS-ACL-002")
        self.assertEqual(status_of(check, snap).status, Status.PASS)

    def test_cert_publishers_computers_are_not_flagged(self) -> None:
        snap = fresh()
        snap.groups["Cert Publishers"]["members"] = [computer("CA1", 1500)]
        check = next(c for c in all_checks() if c.id == "ADS-PRIV-004")
        self.assertEqual(status_of(check, snap).status, Status.PASS)


class EscNegativeTests(unittest.TestCase):
    def esc1(self, snap):
        return next(c for c in all_checks() if c.id == "ADS-PKI-001").run(snap)[0].status

    def test_manager_approval_blocks_esc1(self) -> None:
        snap = fresh()
        publish(snap, template("T", name_flag=1, enroll_flag=0x2))
        self.assertEqual(self.esc1(snap), Status.PASS)

    def test_unpublished_template_is_not_reported(self) -> None:
        snap = fresh()
        snap.pki["templates"].append(template("T", name_flag=1))
        self.assertEqual(self.esc1(snap), Status.PASS)

    def test_admin_only_enrollment_is_not_reported(self) -> None:
        snap = fresh()
        t = template("T", name_flag=1)
        t["sd"] = type(t["sd"])(DOM + "-512", None, t["sd"].aces[:2] + (
            Ace(5, 0, 0x100, DOM + "-512", ENROLL),), True)
        publish(snap, t)
        self.assertEqual(self.esc1(snap), Status.PASS)

    def test_server_auth_only_template_is_not_esc1(self) -> None:
        snap = fresh()
        publish(snap, template("T", name_flag=1, ekus=["1.3.6.1.5.5.7.3.1"]))
        self.assertEqual(self.esc1(snap), Status.PASS)

    def test_no_enterprise_ca_passes(self) -> None:
        snap = fresh()
        snap.pki = {"cas": [], "templates": []}
        self.assertEqual(self.esc1(snap), Status.PASS)


def set_uac_fn(rec, add=0, remove=0):  # kept for readability of the helpers above
    set_uac(rec, add, remove)


if __name__ == "__main__":
    unittest.main()
