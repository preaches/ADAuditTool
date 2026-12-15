"""Collector, SYSVOL/registry readers, engine, reports and CLI against synthetic data."""

import json
import tempfile
import unittest
from pathlib import Path

from adsentinel.cli import main
from adsentinel.core import Status
from adsentinel.engine import run_checks
from adsentinel.ldap_reader import DirectoryEntry, ReadOnlyLDAP
from adsentinel.localhost import read_registry, scan_sysvol
from adsentinel.report import to_html, to_json
from adsentinel.sd import GENERIC_ALL
from adsentinel.snapshot import Collector, Snapshot
from tests.helpers import DOM, NOW, ace_bin, fresh, sd_bin, sid_bin, user


def ft(epoch: float) -> str:
    return str(int((epoch + 11_644_473_600) * 10_000_000))


class FakeDirectory:
    """Answers the collector's queries from canned data. Records every query."""

    def __init__(self, fail_on=None) -> None:
        self.queries, self.fail_on = [], fail_on

    def pages(self, query, *, page_size, timeout):
        self.queries.append(query)
        flt, base = query.filter, query.base_dn
        if self.fail_on and self.fail_on in flt:
            raise RuntimeError("simulated failure")
        if base == "":
            rows = [DirectoryEntry("", {"defaultNamingContext": ("DC=corp,DC=local",),
                                        "configurationNamingContext": ("CN=Configuration,DC=corp,DC=local",),
                                        "schemaNamingContext": ("CN=Schema,CN=Configuration,DC=corp,DC=local",),
                                        "domainFunctionality": ("7",), "forestFunctionality": ("7",)})]
        elif query.attributes == ("gPLink",):
            link = "[LDAP://cn={AAAA-1},cn=policies,cn=system,DC=corp,DC=local;0][LDAP://cn={BBBB-2},cn=policies,cn=system,DC=corp,DC=local;3]"
            rows = [DirectoryEntry(base, {"gPLink": (link,)})]
        elif "msDS-PasswordSettings" in flt:
            rows = [DirectoryEntry("CN=PSO", {"cn": ("PSO",), "msDS-MinimumPasswordLength": ("8",),
                                              "msDS-PasswordComplexityEnabled": ("TRUE",),
                                              "msDS-PSOAppliesTo": ("CN=a", "CN=b")})]
        elif "pKIEnrollmentService" in flt:
            raw = sd_bin(DOM + "-512", [ace_bin(0, 0, GENERIC_ALL, DOM + "-512")])
            rows = [DirectoryEntry("CN=CORP-CA", {"cn": ("CORP-CA",), "certificateTemplates": ("User",),
                                                  "nTSecurityDescriptor": (raw,)})]
        elif "pKICertificateTemplate" in flt:
            raw = sd_bin(DOM + "-512", [ace_bin(5, 0, 0x100, DOM + "-513", "0e10c968-78fb-11d2-90d4-00c04f79dc55")])
            rows = [DirectoryEntry("CN=User", {"cn": ("User",), "msPKI-Certificate-Name-Flag": ("1",),
                                               "msPKI-Template-Schema-Version": ("1",),
                                               "pKIExtendedKeyUsage": ("1.3.6.1.5.5.7.3.2",),
                                               "nTSecurityDescriptor": (raw,)})]
        elif "nTSecurityDescriptor" in query.attributes:
            raw = sd_bin(DOM + "-512", [ace_bin(0, 0, GENERIC_ALL, "S-1-5-18")])
            rows = [DirectoryEntry(base, {"nTSecurityDescriptor": (raw,)})]
        elif base == "DC=corp,DC=local" and query.scope == "base":
            rows = [DirectoryEntry(base, {"objectSid": (sid_bin(DOM),), "msDS-Behavior-Version": ("7",),
                                          "ms-DS-MachineAccountQuota": ("10",), "minPwdLength": ("7",),
                                          "lockoutThreshold": ("0",), "pwdProperties": ("1",),
                                          "maxPwdAge": ("-77760000000000",)})]
        elif "objectCategory=person)(objectClass=user" in flt:
            rows = [DirectoryEntry("CN=svc,DC=corp,DC=local", {
                "sAMAccountName": ("svc",), "objectSid": (sid_bin(DOM + "-1200"),),
                "userAccountControl": ("512",), "servicePrincipalName": ("HTTP/web",),
                "pwdLastSet": (ft(NOW - 40 * 86400),), "description": ("password: Summer2024!",),
                "sIDHistory": (sid_bin(DOM + "-512"),)})]
        elif flt == "(objectCategory=computer)":
            rows = [DirectoryEntry("CN=DC1,OU=Domain Controllers,DC=corp,DC=local", {
                "sAMAccountName": ("DC1$",), "objectSid": (sid_bin(DOM + "-1001"),),
                "userAccountControl": ("532480",), "operatingSystem": ("Windows Server 2022",),
                "dnsHostName": ("dc1.corp.local",), "msDS-KeyCredentialLink": ("B:828:AAAA",)})]
        elif flt.startswith("(objectSid="):
            rows = [DirectoryEntry("CN=Domain Admins,CN=Users,DC=corp,DC=local",
                                   {"sAMAccountName": ("Domain Admins",)})]
        elif "memberOf:1.2.840.113556.1.4.1941" in flt:
            rows = [DirectoryEntry("CN=svc,DC=corp,DC=local", {
                "sAMAccountName": ("svc",), "objectSid": (sid_bin(DOM + "-1200"),),
                "userAccountControl": ("512",), "objectClass": ("top", "person", "user")})]
        elif flt == "(objectClass=trustedDomain)":
            rows = [DirectoryEntry("CN=ext.local,CN=System,DC=corp,DC=local", {
                "trustPartner": ("ext.local",), "trustDirection": ("3",), "trustType": ("2",),
                "trustAttributes": ("0",)})]
        elif "lDAPDisplayName" in flt:
            rows = [DirectoryEntry("CN=ms-Mcs-AdmPwd", {"lDAPDisplayName": ("ms-Mcs-AdmPwd",)})]
        elif "dSHeuristics" in query.attributes:
            rows = [DirectoryEntry(base, {"dSHeuristics": ("0000002",)})]
        elif "msDS-EnabledFeatureBL" in query.attributes:
            rows = [DirectoryEntry(base, {"msDS-EnabledFeatureBL": ("CN=x",)})]
        else:
            rows = []
        yield tuple(rows)


class CollectorTests(unittest.TestCase):
    def collect(self, **kw) -> Snapshot:
        return Collector(ReadOnlyLDAP(FakeDirectory(**kw), delay=0), "DC1").run()

    def test_collects_and_sanitizes(self) -> None:
        snap = self.collect()
        self.assertEqual(snap.unavailable, {})
        self.assertEqual(snap.domain["sid"], DOM)
        self.assertEqual(snap.domain["maq"], 10)
        svc = user(snap, "svc")
        self.assertTrue(svc["secret_in_text"])
        self.assertNotIn("Summer2024", json.dumps(snap.to_json()))     # secret text never stored
        self.assertEqual(svc["sid_history"], [DOM + "-512"])
        self.assertTrue(snap.computers[0]["is_dc"])
        self.assertEqual(snap.computers[0]["keycred_count"], 1)       # count only
        self.assertEqual(snap.groups["Domain Admins"]["members"][0]["sam"], "svc")
        self.assertEqual(snap.trusts[0]["partner"], "ext.local")
        self.assertEqual(snap.config["dsheuristics"], "0000002")
        self.assertIn("Domain root", snap.sds)
        self.assertEqual(snap.pki["cas"][0]["templates"], ["User"])
        self.assertEqual((snap.psos[0]["min_length"], snap.psos[0]["applies_to"]), (8, 2))
        self.assertEqual(snap.gpo_links["domain"], [{"guid": "{AAAA-1}", "disabled": False, "enforced": False},
                                                     {"guid": "{BBBB-2}", "disabled": True, "enforced": True}])
        template = snap.pki["templates"][0]
        self.assertEqual((template["name_flag"], template["schema"]), (1, 1))
        self.assertEqual(template["sd"].aces[0].object_type, "0e10c968-78fb-11d2-90d4-00c04f79dc55")

    def test_one_failing_dataset_does_not_stop_the_rest(self) -> None:
        snap = self.collect(fail_on="(objectCategory=computer)")
        self.assertIn("computers", snap.unavailable)
        self.assertTrue(snap.users and snap.trusts)

    def test_snapshot_json_round_trip(self) -> None:
        snap = self.collect()
        again = Snapshot.from_json(json.loads(json.dumps(snap.to_json())))
        self.assertEqual(again.sds["Domain root"].owner, DOM + "-512")
        self.assertEqual(again.pki["templates"][0]["sd"].aces[0].sid, DOM + "-513")
        self.assertEqual(len(again.users), len(snap.users))

    def test_only_search_queries_use_approved_shapes(self) -> None:
        fake = FakeDirectory()
        Collector(ReadOnlyLDAP(fake, delay=0), "x").run()
        self.assertTrue(fake.queries)
        self.assertTrue(all(q.filter.startswith("(") for q in fake.queries))


class LocalReaderTests(unittest.TestCase):
    def test_sysvol_scan_reports_locations_not_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gpp = root / "corp.local" / "Policies" / "{A}" / "Machine" / "Preferences" / "Groups"
            gpp.mkdir(parents=True)
            (gpp / "Groups.xml").write_text('<Groups>\n<Properties cpassword="SECRETBLOB123"/>\n</Groups>')
            (root / "corp.local" / "scripts").mkdir()
            (root / "corp.local" / "scripts" / "map.bat").write_text("echo hi\nnet use Z: \\\\s\\x /user:bob Hunter2pw\n")
            (root / "corp.local" / "scripts" / "ok.bat").write_text("echo password=%1\n")
            found = scan_sysvol(root)
            kinds = {(f["kind"], f["line"]) for f in found}
            self.assertIn(("gpp-cpassword", 2), kinds)
            self.assertIn(("script-credential", 2), kinds)
            self.assertNotIn("SECRETBLOB123", json.dumps(found))
            self.assertNotIn("Hunter2pw", json.dumps(found))

    def test_registry_reader_uses_injected_reader_and_survives_errors(self) -> None:
        def reader(key, name):
            if name == "RunAsPPL":
                raise OSError("denied")
            return 1
        values, reason = read_registry(reader)
        self.assertEqual(reason, "")
        self.assertTrue(any(k.endswith("|RunAsPPL") and v is None for k, v in values.items()))
        self.assertTrue(any(v == 1 for v in values.values()))


class LogFileTests(unittest.TestCase):
    def test_each_scan_logs_to_its_own_file_and_releases_it(self) -> None:
        import json as _json
        import logging
        from adsentinel.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "s.json"
            fixture.write_text(_json.dumps(fresh().to_json()))
            for name in ("one", "two"):
                main(["scan", "--fixture", str(fixture), "--out", str(Path(tmp) / name)])
            for name in ("one", "two"):
                text = (Path(tmp) / name / "adsentinel.log").read_text(encoding="utf-8")
                self.assertEqual(text.count("started by"), 1)       # not mixed between scans
            self.assertEqual(logging.getLogger("adsentinel").handlers, [])
            for name in ("one", "two"):                              # fails on Windows if still open
                (Path(tmp) / name / "adsentinel.log").unlink()


class RangedAttributeTests(unittest.TestCase):
    def test_range_suffix_is_merged_and_recorded(self) -> None:
        class Ranged:
            def pages(self, query, *, page_size, timeout):
                yield [DirectoryEntry("CN=svc", {"servicePrincipalName;range=0-1": ("a/x", "b/x"),
                                                 "sAMAccountName": ("svc",)}),
                       DirectoryEntry("CN=ok", {"servicePrincipalName;range=0-*": ("c/x",)})]
        ldap = ReadOnlyLDAP(Ranged(), delay=0)
        from adsentinel.ldap_reader import SearchQuery
        entries = list(ldap.search(SearchQuery("DC=corp,DC=local", "(objectClass=user)",
                                               ("servicePrincipalName", "sAMAccountName"))))
        self.assertEqual(entries[0].attributes["servicePrincipalName"], ("a/x", "b/x"))
        self.assertEqual(entries[1].attributes["servicePrincipalName"], ("c/x",))
        self.assertEqual(ldap.truncated, ["CN=svc (servicePrincipalName)"])   # '0-*' means complete

    def test_collector_reports_truncation(self) -> None:
        directory = FakeDirectory()
        ldap = ReadOnlyLDAP(directory, delay=0)
        ldap.truncated.append("CN=big (servicePrincipalName)")
        snap = Collector(ldap, "dc1").run()
        self.assertIn("complete attribute values", snap.unavailable)
        self.assertIn("CN=big", snap.unavailable["complete attribute values"])


class EngineAndCliTests(unittest.TestCase):
    def test_scoring_on_healthy_and_vulnerable_domain(self) -> None:
        good = run_checks(fresh())
        self.assertEqual(good.global_score, 0.0)
        self.assertEqual(good.coverage[0], good.coverage[1])
        self.assertEqual(good.maturity, "level 4")
        bad = fresh()
        bad.domain["maq"] = 10
        result = run_checks(bad)
        self.assertEqual(result.global_score, 75.0)
        self.assertEqual(result.maturity, "level 1")              # High gap sits at level 2
        worse = fresh()
        worse.sysvol = [{"kind": "gpp-cpassword", "path": "a.xml", "line": 1}]
        self.assertEqual(run_checks(worse).maturity, "below level 1")  # Critical gap at level 1

    def test_unavailable_data_lowers_coverage_not_score(self) -> None:
        snap = fresh()
        snap.unavailable["registry"] = "not a DC"
        result = run_checks(snap)
        self.assertLess(result.coverage[0], result.coverage[1])
        self.assertEqual(result.global_score, 0.0)
        self.assertEqual(result.counts["NOT_EVALUATED"], 15)

    def test_reports_escape_markup_and_hide_nothing_important(self) -> None:
        snap = fresh()
        snap.users[3]["sam"] = "<script>alert(1)</script>"
        snap.users[3]["uac"] |= 0x400000
        result = run_checks(snap)
        html = to_html(result)
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;", html)
        data = json.loads(to_json(result))
        self.assertTrue(any(f["id"] == "ADS-KRB-003" and f["status"] == "FAIL" for f in data["findings"]))

    def test_cli_scan_fixture_and_output_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "snap.json"
            snap = fresh()
            snap.domain["maq"] = 10
            fixture.write_text(json.dumps(snap.to_json()))
            out = Path(tmp) / "out"
            code = main(["scan", "--fixture", str(fixture), "--out", str(out)])
            self.assertEqual(code, 1)                                  # one High failure
            self.assertTrue((out / "report.html").is_file() and (out / "report.json").is_file())
            with self.assertRaises(SystemExit):
                main(["scan", "--fixture", str(fixture), "--out", str(Path(tmp) / "SYSVOL" / "x")])

    def test_critical_failure_sets_exit_code_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap = fresh()
            snap.sysvol = [{"kind": "gpp-cpassword", "path": "a.xml", "line": 1}]
            fixture = Path(tmp) / "s.json"
            fixture.write_text(json.dumps(snap.to_json()))
            self.assertEqual(main(["scan", "--fixture", str(fixture), "--out", str(Path(tmp) / "o")]), 2)

    def test_list_and_explain(self) -> None:
        self.assertEqual(main(["list-checks"]), 0)
        self.assertEqual(main(["explain", "ADS-KRB-001"]), 0)
        self.assertEqual(main(["explain", "NOPE"]), 3)


if __name__ == "__main__":
    unittest.main()
