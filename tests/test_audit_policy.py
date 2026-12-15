"""Advanced audit policy (audit.csv) reading and the check on it."""

import tempfile
import unittest
from pathlib import Path

from adsentinel.checks.gpo import REQUIRED_AUDIT
from adsentinel.core import Status
from adsentinel.engine import run_checks
from adsentinel.localhost import scan_audit_policies
from tests.helpers import fresh

KERB_AS = "{0cce9242-69ae-11d9-bed3-505054503030}"
HEADER = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\n"


def row(guid, value, target="System"):
    return ",%s,Name,%s,x,,%d\n" % (target, guid.upper().replace("0CCE", "0CCE"), value)


def result(policies, links=None):
    snap = fresh()
    snap.audit_policies = policies
    snap.gpo_links = links or {}
    return {f.check_id: f for f in run_checks(snap).findings}["ADS-GPO-005"]


def policy(gpo="{P}", **overrides):
    settings = {g: 3 for g in REQUIRED_AUDIT}
    settings.update(overrides)
    return {"gpo": gpo, "path": "audit.csv", "settings": settings}


class ReaderTests(unittest.TestCase):
    def test_reads_csv_in_either_encoding_and_ignores_user_policy_and_junk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for index, encoding in enumerate(("utf-8-sig", "utf-16")):
                folder = Path(tmp) / ("{G%d}" % index) / "Machine/Microsoft/Windows NT/Audit"
                folder.mkdir(parents=True)
                body = HEADER + row(KERB_AS, 3) + row("{0CCE9215-69AE-11D9-BED3-505054503030}", 1, "User") \
                    + ",System,Bad,{0CCE923C-69AE-11D9-BED3-505054503030},x,,notanumber\n"
                (folder / "audit.csv").write_bytes(body.encode(encoding))
            found = sorted(scan_audit_policies(Path(tmp)), key=lambda f: f["gpo"])
        self.assertEqual([f["gpo"] for f in found], ["{G0}", "{G1}"])
        for item in found:
            self.assertEqual(item["settings"], {KERB_AS: 3})


class CheckTests(unittest.TestCase):
    def test_full_policy_passes(self) -> None:
        self.assertEqual(result([policy()]).status, Status.PASS)

    def test_missing_and_partial_subcategories_warn(self) -> None:
        out = result([policy(**{KERB_AS: 1, "{0cce923c-69ae-11d9-bed3-505054503030}": 0})])
        self.assertEqual(out.status, Status.WARNING)
        text = " ".join(o.identifier + o.location for o in out.affected_objects)
        self.assertIn("Kerberos Authentication Service", text)
        self.assertIn("Directory Service Changes", text)
        self.assertIn("success only", text)

    def test_settings_of_several_gpos_are_combined(self) -> None:
        a = policy("{A}", **{KERB_AS: 1})
        b = {"gpo": "{B}", "path": "x", "settings": {KERB_AS: 2}}
        self.assertEqual(result([a, b]).status, Status.PASS)      # success from A + failure from B

    def test_unlinked_gpo_does_not_count_when_link_data_exists(self) -> None:
        links = {"domain": [], "dc_ou": [{"guid": "{OTHER}", "disabled": False, "enforced": False}]}
        self.assertEqual(result([policy("{P}")], links).status, Status.WARNING)
        links["dc_ou"] = [{"guid": "{P}", "disabled": False, "enforced": False}]
        self.assertEqual(result([policy("{P}")], links).status, Status.PASS)

    def test_no_audit_csv_at_all_warns_and_unreadable_sysvol_is_not_evaluated(self) -> None:
        self.assertEqual(result([]).status, Status.WARNING)
        snap = fresh()
        snap.unavailable["audit_policies"] = "SYSVOL folder not found"
        found = {f.check_id: f for f in run_checks(snap).findings}
        self.assertEqual(found["ADS-GPO-005"].status, Status.NOT_EVALUATED)


if __name__ == "__main__":
    unittest.main()
