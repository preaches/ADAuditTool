"""Remediation scripts and scan comparison."""

import json
import tempfile
import unittest
from pathlib import Path

from adsentinel.cli import main
from adsentinel.core import AffectedObject, Finding, Status
from adsentinel.diff import compare
from adsentinel.engine import run_checks
from adsentinel.remediation import build_script, ps_quote
from adsentinel.report import to_json
from tests.helpers import DOM, fresh, user


def finding(check_id, *locations, status=Status.FAIL):
    return Finding(check_id, status, "x", tuple(AffectedObject("n", loc) for loc in locations))


class RemediationTests(unittest.TestCase):
    def test_scripts_are_dry_run_with_backup(self) -> None:
        text = build_script(finding("ADS-ACC-001", "CN=bob,DC=corp,DC=local"), "t", "impact", "now")
        self.assertIn("if (-not $Apply)", text)
        self.assertIn("Export-Csv -Path $backup", text)
        self.assertIn("SupportsShouldProcess", text)
        self.assertIn("'CN=bob,DC=corp,DC=local'", text)

    def test_object_names_cannot_inject_powershell(self) -> None:
        evil = "CN=a'; Remove-ADUser -Identity x #,DC=corp"
        self.assertEqual(ps_quote(evil), "'CN=a''; Remove-ADUser -Identity x #,DC=corp'")
        text = build_script(finding("ADS-ACC-001", evil), "t", "i", "now")
        self.assertIn("'CN=a''; Remove-ADUser", text)          # stays inside the quoted literal
        with self.assertRaises(ValueError):
            ps_quote("a\nRemove-ADUser x")

    def test_no_script_for_passing_or_unsupported_checks(self) -> None:
        self.assertIsNone(build_script(finding("ADS-ACC-001", "x", status=Status.PASS), "t", "i", "n"))
        self.assertIsNone(build_script(finding("ADS-ACL-001", "x"), "t", "i", "n"))

    def test_scan_writes_scripts_but_runs_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap = fresh()
            snap.domain["maq"] = 10
            user(snap, "alice")["uac"] |= 0x20
            fixture = Path(tmp) / "s.json"
            fixture.write_text(json.dumps(snap.to_json()))
            main(["scan", "--fixture", str(fixture), "--out", str(Path(tmp) / "o")])
            names = {p.name for p in (Path(tmp) / "o" / "remediation").glob("*.ps1")}
            self.assertEqual(names, {"ADS-DOM-001.ps1", "ADS-ACC-001.ps1"})


class DiffTests(unittest.TestCase):
    def report(self, tmp, name, mutate):
        snap = fresh()
        mutate(snap)
        path = Path(tmp) / name
        path.write_text(to_json(run_checks(snap)))
        return path

    def test_new_fixed_changed_and_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def before(s):
                s.domain["maq"] = 10
                user(s, "alice")["uac"] |= 0x400000
                s.unavailable["trusts"] = "denied"
            def after(s):
                user(s, "alice")["uac"] |= 0x20                 # new problem
                user(s, "da1")["uac"] |= 0x400000               # same check, another object
                s.users.append(dict(user(s, "alice"), sam="bob", dn="CN=bob", sid=DOM + "-1999", uac=0x200 | 0x400000))
            text = compare(self.report(tmp, "a.json", before), self.report(tmp, "b.json", after))
            self.assertIn("ADS-DOM-001", text.split("## Fixed")[1].split("##")[0])
            self.assertIn("ADS-ACC-001", text.split("## New problems")[1].split("##")[0])
            self.assertIn("ADS-KRB-003", text.split("## Changed objects")[1].split("##")[0])
            self.assertIn("ADS-TRUST-001", text.split("## Cannot compare")[1])   # unknown, not 'fixed'

    def test_cli_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = self.report(tmp, "a.json", lambda s: None)
            self.assertEqual(main(["diff", str(a), str(a), "--out", str(Path(tmp) / "d.md")]), 0)
            self.assertTrue((Path(tmp) / "d.md").is_file())


if __name__ == "__main__":
    unittest.main()
