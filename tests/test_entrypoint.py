"""The PyInstaller entry file runs as a plain script, so it must not use relative imports."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class EntryPointTests(unittest.TestCase):
    def run_entry(self, *args):
        env = dict(os.environ, ADSENTINEL_NO_UI="1")           # never open a real window in tests
        with tempfile.TemporaryDirectory() as elsewhere:      # not the project folder
            return subprocess.run([sys.executable, str(ROOT / "adsentinel_exe.py"), *args],
                                  cwd=elsewhere, capture_output=True, text=True, timeout=60,
                                  stdin=subprocess.DEVNULL, env=env)

    def test_list_checks_works_as_plain_script(self) -> None:
        done = self.run_entry("list-checks")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("ADS-KRB-001", done.stdout)

    def test_no_arguments_prints_usage_and_exits_cleanly(self) -> None:
        done = self.run_entry()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("scan --save-snapshot", done.stdout)

    def test_bad_arguments_return_an_exit_code_not_a_traceback(self) -> None:
        done = self.run_entry("nonsense")
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn("Traceback", done.stderr)

    def test_entry_files_use_no_relative_imports(self) -> None:
        for name in ("adsentinel_exe.py", "adsentinel/__main__.py"):
            self.assertNotIn("from .", (ROOT / name).read_text(encoding="utf-8"), name)


if __name__ == "__main__":
    unittest.main()
