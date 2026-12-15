"""Double-click (or run with pythonw) to open ADSentinel without a console window."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from adsentinel.ui import launch  # noqa: E402

sys.exit(launch())
