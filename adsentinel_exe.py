"""Entry point for both PyInstaller builds. It uses absolute imports because PyInstaller runs
this file as a plain script, where the relative import in adsentinel/__main__.py fails.

* ADSentinel.exe is built as a windowed app: double-click opens the window with no console
  behind it. Started with arguments from a command prompt, it attaches to that console so
  the command line still works (for scripts, prefer ADSentinel-cli.exe, which waits).
* ADSentinel-cli.exe is the console build of the same code.
"""

import os
import sys

from adsentinel.cli import main

USAGE = ("ADSentinel: read-only Active Directory assessment. Run it on a domain controller.\n"
         "    ADSentinel.exe                       open the window\n"
         "    ADSentinel-cli.exe scan --save-snapshot\n"
         "    ADSentinel-cli.exe list-checks --presets\n"
         "    ADSentinel-cli.exe --help\n")


def attach_parent_console() -> None:
    """A windowed build has no stdout. Borrow the console of the command prompt that started
    us, if there is one, so --help and scan output are visible."""
    if sys.platform != "win32" or (sys.stdout is not None and sys.stderr is not None):
        return
    import ctypes
    kernel = ctypes.windll.kernel32
    if not kernel.AttachConsole(-1):              # ATTACH_PARENT_PROCESS
        kernel.AllocConsole()
    sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")
    sys.stderr = sys.stdout
    sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")


def run() -> int:
    if len(sys.argv) == 1 and not os.environ.get("ADSENTINEL_NO_UI"):
        from adsentinel.ui import launch          # double-click: open the window
        code = launch()
        if code != 3:
            return code                           # 3 = no tkinter or no display: show usage
    attach_parent_console()
    if len(sys.argv) == 1:
        print(USAGE)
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
