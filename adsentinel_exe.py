"""Entry point for the PyInstaller build. It uses absolute imports because PyInstaller runs
this file as a plain script, where the relative import in adsentinel/__main__.py fails."""

import os
import sys

from adsentinel.cli import main


def run() -> int:
    if len(sys.argv) == 1 and not os.environ.get("ADSENTINEL_NO_UI"):
        from adsentinel.ui import launch          # double-click: open the window
        code = launch()
        if code != 3:
            return code                           # 3 = no tkinter or no display: show usage
    if len(sys.argv) == 1:
        print("ADSentinel: read-only Active Directory audit. Run it on a domain controller.\n"
              "Open a command prompt in this folder and run:\n"
              "    ADSentinel.exe scan --save-snapshot\n"
              "    ADSentinel.exe list-checks\n"
              "    ADSentinel.exe --help\n")
        try:
            if sys.stdin and sys.stdin.isatty():
                input("Press Enter to close...")
        except (EOFError, OSError, RuntimeError):
            pass          # no usable console input (Windows reports NUL as a terminal)
        return 0
    try:
        return main()
    except SystemExit as exc:          # argparse exits with SystemExit; pass the code through
        return int(exc.code) if isinstance(exc.code, int) else 1


if __name__ == "__main__":
    sys.exit(run())
