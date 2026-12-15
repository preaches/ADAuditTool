"""Everything the exe loads by name must be listed, and every module must be bundled."""

import re
import unittest
from pathlib import Path

from adsentinel.checks.base import MODULES

ROOT = Path(__file__).resolve().parent.parent


class PackagingTests(unittest.TestCase):
    def test_check_modules_list_matches_the_folder(self) -> None:
        on_disk = {p.stem for p in (ROOT / "adsentinel" / "checks").glob("*.py")} - {"__init__", "base"}
        self.assertEqual(set(MODULES), on_disk)

    def test_build_bundles_the_whole_package(self) -> None:
        text = (ROOT / "build.ps1").read_text(encoding="utf-8")
        self.assertRegex(text, r"--collect-submodules[\"',\s]+adsentinel\b")   # dynamic imports are invisible to PyInstaller
        self.assertIn("adsentinel_exe.py", text)

    def test_window_build_has_no_console_and_an_icon(self) -> None:
        text = (ROOT / "build.ps1").read_text(encoding="utf-8")
        self.assertIn("--windowed --name ADSentinel ", text)
        self.assertIn("--console --name ADSentinel-cli", text)
        ico = (ROOT / "assets" / "ADSentinel.ico").read_bytes()
        self.assertEqual(ico[:4], b"\0\0\1\0")                                  # ICO header
        self.assertGreaterEqual(int.from_bytes(ico[4:6], "little"), 6)            # several sizes
        from adsentinel import assets
        import base64
        self.assertEqual(base64.b64decode(assets.LOGO_64)[:8], b"\x89PNG\r\n\x1a\n")

    def test_no_other_dynamic_imports(self) -> None:
        for path in (ROOT / "adsentinel").rglob("*.py"):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if re.search(r"import_module|__import__", line) and path.name != "base.py":
                    self.fail("dynamic import in %s:%d needs a bundling entry" % (path.name, number))


if __name__ == "__main__":
    unittest.main()
