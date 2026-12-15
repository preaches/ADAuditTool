"""Window logic (no tkinter) plus a run of the window class against a stand-in tkinter."""

import json
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from adsentinel import ui, ui_model as m
from adsentinel.engine import run_checks
from adsentinel.report import to_json
from tests.helpers import fresh, user


def sample_report(**overrides) -> m.Report:
    snap = fresh()
    snap.domain["maq"] = 10
    user(snap, "alice")["uac"] |= 0x20
    snap.unavailable["registry"] = "not a DC"
    return m.report_from_result(run_checks(snap))


class ModelTests(unittest.TestCase):
    def test_filters_sort_and_search(self) -> None:
        report = sample_report()
        problems = m.visible(report, "Problems")
        self.assertTrue(problems and all(r["status"] in ("FAIL", "WARNING") for r in problems))
        ranks = [(m.STATUS_RANK[r["status"]], m.SEVERITY_RANK[r["severity"]]) for r in problems]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(len(m.visible(report, "All")), len(report.findings))
        self.assertTrue(all(r["status"] == "PASS" for r in m.visible(report, "Passed")))
        self.assertTrue(all(r["status"] == "NOT_EVALUATED" for r in m.visible(report, "Not evaluated")))
        self.assertEqual([r["id"] for r in m.visible(report, "All", search=" ads-dom-001 ")], ["ADS-DOM-001"])
        category = problems[0]["category"]
        self.assertTrue(all(r["category"] == category for r in m.visible(report, "All", category)))
        self.assertEqual(m.visible(report, "All", search="zzz-no-match"), [])
        self.assertEqual(m.categories(report)[0], m.ALL_CATEGORIES)

    def test_cards_and_not_collected(self) -> None:
        report = sample_report()
        cards = dict(m.summary_cards(report))
        self.assertEqual(cards["Coverage"], "%d / %d checks" % (report.evaluated, report.total))
        self.assertIn("registry", m.not_collected_text(report))
        self.assertEqual(m.not_collected_text(m.Report()), "Everything was collected.")
        self.assertEqual(dict(m.summary_cards(m.Report()))["Risk score"], "n/a")

    def test_detail_text_has_fix_impact_and_caps_long_lists(self) -> None:
        report = sample_report()
        row = next(r for r in report.findings if r["id"] == "ADS-DOM-001")
        text = m.detail(row)
        self.assertIn("How to fix:", text)
        self.assertIn("What may break when you fix it:", text)
        row = dict(row, affected=[{"id": str(i), "location": "x"} for i in range(m.MAX_OBJECTS_SHOWN + 25)])
        self.assertIn("and 25 more", m.detail(row))
        self.assertIn("ADS-ZZZ-999", m.detail({"id": "ADS-ZZZ-999", "title": "unknown check"}))

    def test_detail_points_to_the_fix_script_when_it_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "remediation").mkdir()
            (Path(tmp) / "remediation" / "ADS-DOM-001.ps1").write_text("x")
            row = next(r for r in sample_report().findings if r["id"] == "ADS-DOM-001")
            self.assertIn("ADS-DOM-001.ps1", m.detail(row, Path(tmp)))
            self.assertNotIn("Fix script", m.detail(row, Path(tmp) / "nowhere"))

    def test_load_report_roundtrip_and_clear_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "report.json"
            good.write_text(to_json(run_checks(fresh())))
            report = m.load_report(good)
            self.assertEqual(report.folder, Path(tmp))
            self.assertEqual(report.total, len(report.findings))
            bad = Path(tmp) / "bad.json"
            for content in ("not json", "[1, 2]", '{"findings": 5}'):
                bad.write_text(content)
                with self.assertRaises(ValueError):
                    m.load_report(bad)
            with self.assertRaises(ValueError):
                m.load_report(Path(tmp) / "missing.json")

    def test_scan_args_match_the_command_line(self) -> None:
        args = m.build_scan_args(server=" dc1 ", ldaps=True, out_root="C:/r", snapshot="")
        self.assertEqual((args.server, args.ldaps, args.fixture, args.page_size, args.delay),
                         ("dc1", True, None, 500, 0.1))
        self.assertIn("ADSentinel_", args.out)
        from adsentinel.cli import main
        self.assertEqual(main(["scan", "--help"][:0] or ["list-checks"]), 0)   # parser still builds

    def test_scan_job_runs_in_background_and_reports_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "s.json"
            fixture.write_text(json.dumps(fresh().to_json()))
            job = m.ScanJob(m.build_scan_args(snapshot=str(fixture), out_root=tmp))
            job.start()
            deadline = time.time() + 30
            event = None
            stages = []
            while (event is None or event[0] == "progress") and time.time() < deadline:
                event = job.poll()
                if event and event[0] == "progress":
                    stages.append(event[1][0])
                time.sleep(0.01)
            self.assertIn("Analysis", stages)
            self.assertEqual(event[0], "done")
            self.assertEqual(event[1].total, event[1].evaluated)
            self.assertTrue((event[1].folder / "report.html").is_file())
            self.assertFalse(job.running)
            bad = m.ScanJob(m.build_scan_args(snapshot=str(Path(tmp) / "missing.json"), out_root=tmp))
            bad.run()                                           # synchronous
            kinds = []
            while (e := bad.poll()) is not None:
                kinds.append(e[0])
            self.assertEqual(kinds[-1], "error")

    def test_compare_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.json"
            path.write_text(to_json(run_checks(fresh())))
            self.assertIn("# Scan comparison", m.compare_reports(path, path))


class FakeVar:
    default = ""

    def __init__(self, master=None, value=None, name=None) -> None:
        self.value = self.default if value is None else value      # real tk: "" / False when unset

    def get(self):
        return self.value

    def set(self, value) -> None:
        self.value = value

    def trace_add(self, *_args) -> None:
        pass


class FakeBool(FakeVar):
    default = False


class FakeInt(FakeVar):
    default = 0


class WindowWithStandInTk(unittest.TestCase):
    """Catches typos and wrong names in the window code. Real drawing is checked by
    'ADSentinel.exe ui --selftest' on Windows during the build."""

    def make_app(self):
        tk = mock.MagicMock()
        tk.StringVar = FakeVar
        tk.BooleanVar = FakeBool
        ttk = mock.MagicMock()
        module = types.ModuleType("tkinter")
        module.__dict__.update({"StringVar": FakeVar, "BooleanVar": FakeBool, "IntVar": FakeInt,
                                "Tk": tk.Tk, "Text": tk.Text, "Frame": tk.Frame, "Label": tk.Label,
                                "Canvas": tk.Canvas, "Button": tk.Button, "Entry": tk.Entry,
                                "Checkbutton": tk.Checkbutton, "Radiobutton": tk.Radiobutton,
                                "Spinbox": tk.Spinbox, "font": tk.font})
        module.ttk = ttk
        patches = {"tkinter": module, "tkinter.ttk": ttk, "tkinter.filedialog": mock.MagicMock(),
                   "tkinter.messagebox": mock.MagicMock()}
        return mock.patch.dict(sys.modules, patches)

    def test_window_builds_shows_a_report_and_filters(self) -> None:
        with self.make_app():
            app = ui.App()
            app.show(sample_report())
            self.assertEqual(set(app.rows), {r["id"] for r in sample_report().findings})
            app.view.set("All")
            app.refresh()
            app.tree.set_children.assert_called()
            shown = app.tree.set_children.call_args[0][1:]
            self.assertEqual(len(shown), len(app.report.findings))
            app.search.set("kerberos")
            app.refresh()
            self.assertLess(len(app.tree.set_children.call_args[0][1:]), len(shown))
            app.tree.selection.return_value = ("ADS-DOM-001",)
            app.select()
            app.open_in_folder("report.html")                   # nothing scanned yet: only a message
            self.assertIn("Run a scan", app.status.get())

    def test_selftest_report_is_valid(self) -> None:
        report = m.parse_report(ui.SELFTEST_REPORT)
        self.assertEqual(len(report.findings), 3)

    def test_signin_fields_and_automatic_settings(self) -> None:
        with self.make_app(), mock.patch.object(m.ScanJob, "start") as start:
            app = ui.App()
            app.username.set("CORP\\operator")
            app.start_scan()
            start.assert_not_called()
            app.password.set("fixture-only")
            app.start_scan()
            start.assert_called_once()
            self.assertEqual(app.password.get(), "")
            self.assertNotIn("fixture-only", repr(app.job.args))
            self.assertIsNone(app.job.args.server)
            self.assertFalse(app.job.args.ldaps)
            self.assertFalse(app.job.args.no_registry or app.job.args.no_sysvol)
            app.job.signin.clear()
            app.snapshot.set("local.json")
            app.update_signin()
            app.password_entry.configure.assert_called_with(state="disabled")
            app.start_scan()
            self.assertIsNone(app.job.signin)


if __name__ == "__main__":
    unittest.main()
