"""GPO security template parsing and the checks built on it."""

import tempfile
import unittest
from pathlib import Path

from adsentinel.checks import gpo
from adsentinel.core import Status
from adsentinel.engine import run_checks
from adsentinel.localhost import parse_inf, scan_gpo_templates
from tests.helpers import DOM, fresh

INF = """[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = 8
ClearTextPassword = 0
[Registry Values]
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,5
MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,1
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544,*S-1-5-21-1-2-3-513
SeBackupPrivilege = *S-1-5-32-544
"""


def template(**parts):
    base = {"gpo": "{G}", "path": "p", "system_access": {}, "registry": {}, "rights": {}}
    base.update(parts)
    return base


def status_of(check_id, templates):
    snap = fresh()
    snap.gpo_links = {}
    snap.gpo_templates = templates
    return {f.check_id: f for f in run_checks(snap).findings}[check_id]


class ParserTests(unittest.TestCase):
    def test_reads_utf16_files_like_windows_writes_them(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "corp.local/Policies/{ABC}/Machine/Microsoft/Windows NT/SecEdit"
            folder.mkdir(parents=True)
            (folder / "GptTmpl.inf").write_bytes(INF.encode("utf-16"))
            (Path(tmp) / "corp.local/Policies/{ABC}/Machine/x.txt").write_text("ignored")
            found = scan_gpo_templates(Path(tmp))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["gpo"], "{ABC}")
        self.assertEqual(found[0]["system_access"]["MinimumPasswordLength"], "8")
        self.assertEqual(found[0]["rights"]["SeDebugPrivilege"], ["S-1-5-32-544", "S-1-5-21-1-2-3-513"])

    def test_utf8_comments_and_junk_do_not_crash(self) -> None:
        self.assertEqual(parse_inf("; c\n[A]\nk = v\nbroken line\n=x\n")["a"], {"k": "v", "": "x"})
        self.assertEqual(parse_inf(""), {})


class CheckTests(unittest.TestCase):
    def test_broad_group_rights(self) -> None:
        parsed = scan_template_text(INF)
        result = status_of("ADS-GPO-003", [parsed])
        self.assertEqual(result.status, Status.FAIL)
        self.assertEqual(len(result.affected_objects), 1)          # only the Domain Users entry
        self.assertIn("-513", result.affected_objects[0].location)
        self.assertNotIn("S-1-5-32-544", result.affected_objects[0].location)

    def test_admins_only_passes(self) -> None:
        ok = template(rights={"SeDebugPrivilege": ["S-1-5-32-544"], "SeBackupPrivilege": ["Administrators"]})
        self.assertEqual(status_of("ADS-GPO-003", [ok]).status, Status.PASS)

    def test_name_based_entries_and_harmless_rights(self) -> None:
        self.assertEqual(status_of("ADS-GPO-003", [template(rights={"SeDebugPrivilege": ["Everyone"]})]).status,
                         Status.FAIL)
        self.assertEqual(status_of("ADS-GPO-003", [template(rights={"SeShutdownPrivilege": ["Users"]})]).status,
                         Status.PASS)

    def test_weak_settings_levels(self) -> None:
        self.assertEqual(status_of("ADS-GPO-004", [template(system_access={"MinimumPasswordLength": "8"})]).status,
                         Status.WARNING)
        self.assertEqual(status_of("ADS-GPO-004", [template(system_access={"MinimumPasswordLength": "14",
                                                                           "PasswordComplexity": "1"})]).status,
                         Status.PASS)
        weak = template(registry={r"MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel": "4,1"})
        self.assertEqual(status_of("ADS-GPO-004", [weak]).status, Status.FAIL)
        strong = template(registry={r"MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel": "4,5"})
        self.assertEqual(status_of("ADS-GPO-004", [strong]).status, Status.PASS)

    def test_unparsable_values_are_ignored_not_fatal(self) -> None:
        odd = template(system_access={"MinimumPasswordLength": "abc"},
                       registry={r"MACHINE\x\LmCompatibilityLevel": "garbage"})
        self.assertEqual(status_of("ADS-GPO-004", [odd]).status, Status.PASS)

    def test_scope_downgrades_unlinked_gpos(self) -> None:
        def run(links):
            snap = fresh()
            snap.gpo_links = links
            snap.gpo_templates = [template(gpo="{G1}", rights={"SeDebugPrivilege": ["Everyone"]},
                                           system_access={"ClearTextPassword": "1"})]
            return {f.check_id: f for f in run_checks(snap).findings}
        live = run({"domain": [{"guid": "{G1}", "disabled": False, "enforced": False}], "dc_ou": []})
        self.assertEqual((live["ADS-GPO-003"].status, live["ADS-GPO-004"].status), (Status.FAIL, Status.FAIL))
        dc = run({"domain": [], "dc_ou": [{"guid": "{g1}", "disabled": False, "enforced": False}]})
        self.assertEqual(dc["ADS-GPO-003"].status, Status.FAIL)         # GUID match ignores case
        off = run({"domain": [{"guid": "{G1}", "disabled": True, "enforced": False}], "dc_ou": []})
        self.assertEqual((off["ADS-GPO-003"].status, off["ADS-GPO-004"].status), (Status.WARNING, Status.WARNING))
        self.assertIn("not linked", off["ADS-GPO-004"].affected_objects[0].location)
        none = run({})                                                  # no link data: stay strict
        self.assertEqual(none["ADS-GPO-003"].status, Status.FAIL)

    def test_not_evaluated_when_sysvol_was_unreadable(self) -> None:
        snap = fresh()
        snap.unavailable["gpo_templates"] = "SYSVOL folder not found"
        found = {f.check_id: f for f in run_checks(snap).findings}
        self.assertEqual(found["ADS-GPO-004"].status, Status.NOT_EVALUATED)
        self.assertEqual(found["ADS-GPO-003"].status, Status.NOT_EVALUATED)


def scan_template_text(text):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / "{G}"
        folder.mkdir()
        (folder / "GptTmpl.inf").write_bytes(text.encode("utf-16"))
        return scan_gpo_templates(Path(tmp))[0]


if __name__ == "__main__":
    unittest.main()
