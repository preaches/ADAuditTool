"""Check selection, presets, profiles and 'collect only what the selected checks need'."""

import argparse
import json
import tempfile
import unittest
from pathlib import Path

from adsentinel import ui_model as m
from adsentinel.cli import apply_selection, main
from adsentinel.engine import run_checks
from adsentinel.selection import (
    PRESETS, Profile, host_matches, host_readers, match_ids, needed_sources, parse_ports, preset_ids,
)
from tests.helpers import fresh


def scan_args(**kw):
    base = dict(profile=None, preset=None, checks=None, skip=None, hosts="all", tls="servers",
                event_days=7, hashfile="x.txt", dsinternals=None, no_registry=False, no_sysvol=False)
    base.update(kw)
    return argparse.Namespace(**base)


class SelectionTests(unittest.TestCase):
    def test_every_preset_resolves(self) -> None:
        for name in PRESETS:
            ids = preset_ids(name)
            self.assertTrue(ids, name)
        self.assertFalse(any(i.startswith("ADS-HOST-") for i in preset_ids("Directory only")))
        self.assertEqual(len(preset_ids("Full assessment")), 118)

    def test_patterns_and_categories(self) -> None:
        self.assertEqual(match_ids(["ads-krb-00*"]), {"ADS-KRB-00%d" % i for i in range(1, 10)})
        self.assertIn("ADS-HOST-001", match_ids(["Servers and clients"]))
        with self.assertRaises(ValueError):
            match_ids(["ADS-NOPE-*"])

    def test_only_needed_collectors_run(self) -> None:
        args = apply_selection(scan_args(checks="ADS-KRB-*"))
        self.assertEqual((args.hosts, args.tls, args.event_days, args.hashfile), ("off", "off", 0, None))
        self.assertTrue(args.no_registry and args.no_sysvol)
        args = apply_selection(scan_args(checks="ADS-HOST-007"))
        self.assertEqual(args.hosts, "all")
        readers = host_readers({"ADS-HOST-007"})
        self.assertTrue(readers["services"] and readers["registry"])
        self.assertFalse(readers["shares"] or readers["sessions"] or readers["adcs"])
        self.assertEqual(needed_sources({"ADS-READY-001"}), {"events"})
        args = apply_selection(scan_args(skip="Servers and clients"))
        self.assertNotIn("ADS-HOST-001", args.selected)

    def test_only_selected_checks_are_reported(self) -> None:
        result = run_checks(fresh(), only={"ADS-KRB-001", "ADS-ACL-007"})
        self.assertEqual({f.check_id for f in result.findings}, {"ADS-KRB-001", "ADS-ACL-007"})

    def test_host_filters(self) -> None:
        c = {"dns": "srv-sql01.corp.local", "sam": "SRV-SQL01$", "dn": "CN=SRV-SQL01,OU=Servers,DC=corp"}
        self.assertTrue(host_matches(c, "srv-*", "", ""))
        self.assertFalse(host_matches(c, "ws*", "", ""))
        self.assertFalse(host_matches(c, "", "*sql*", ""))
        self.assertTrue(host_matches(c, "", "", "ou=servers"))
        self.assertFalse(host_matches(c, "", "", "OU=Clients"))
        self.assertEqual(parse_ports("443, 636;443"), (443, 636))
        with self.assertRaises(ValueError):
            parse_ports("443,http")

    def test_profile_round_trip_and_validation(self) -> None:
        p = Profile(name="Tier0 weekly", checks=["ADS-KRB-001"], include="srv*", tls_ports="636")
        again = Profile.from_json(p.to_json())
        self.assertEqual(again, p)
        self.assertNotIn("password", p.to_json().lower())
        for bad in ({"hosts": "everything"}, {"host_workers": 500}, {"checks": ["ADS-XXX-001"]}):
            data = json.loads(p.to_json())
            data.update(bad)
            with self.assertRaises(ValueError):
                Profile.from_json(json.dumps(data))
        with self.assertRaises(ValueError):
            Profile.from_json('{"name": "not a profile"}')

    def test_cli_profile_and_preset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "s.json"
            snap.write_text(json.dumps(fresh().to_json()))
            prof = Path(tmp) / "p.json"
            Profile(checks=["ADS-KRB-001", "ADS-KRB-003"]).save(prof)
            out = Path(tmp) / "out"
            self.assertEqual(main(["scan", "--fixture", str(snap), "--out", str(out), "--profile", str(prof)]), 0)
            report = json.loads((out / "report.json").read_text())
            self.assertEqual({f["id"] for f in report["findings"]}, {"ADS-KRB-001", "ADS-KRB-003"})
            out2 = Path(tmp) / "out2"
            self.assertEqual(main(["scan", "--fixture", str(snap), "--out", str(out2), "--preset", "AD CS"]), 0)
            ids = {f["id"] for f in json.loads((out2 / "report.json").read_text())["findings"]}
            self.assertTrue(ids and all(i.startswith("ADS-PKI-") for i in ids))
            self.assertEqual(main(["scan", "--fixture", str(snap), "--out", str(out2), "--checks", "nope"]), 3)


class CheckPickerTests(unittest.TestCase):
    def test_picker_state(self) -> None:
        sel = m.CheckSelection()
        self.assertEqual(len(sel.selected), 118)
        cat = "Kerberos"
        self.assertEqual(sel.state(cat), "all")
        sel.toggle("ADS-KRB-001")
        self.assertEqual((sel.state(cat), sel.preset), ("some", "Custom"))
        sel.set_category(cat, False)
        self.assertEqual(sel.state(cat), "none")
        sel.apply_preset("AD CS")
        self.assertEqual(sel.summary()["sources"], ["Directory", "Servers & clients"])
        sel.set_all(False)
        self.assertEqual(sel.summary()["selected"], 0)
        sel.set_severity("Critical", True)
        self.assertTrue(all(sel.by_id[i]["severity"] == "Critical" for i in sel.selected))
        self.assertTrue(sel.in_category("Kerberos", "roast"))
        sel.load([])
        self.assertEqual(sel.saved(), [])

    def test_args_from_profile_with_selection(self) -> None:
        args = m.args_from_profile(Profile(), selected={"ADS-KRB-001"})
        self.assertEqual((args.hosts, args.tls, args.selected), ("off", "off", {"ADS-KRB-001"}))
        with self.assertRaises(ValueError):
            m.args_from_profile(Profile(), selected=set())


if __name__ == "__main__":
    unittest.main()
