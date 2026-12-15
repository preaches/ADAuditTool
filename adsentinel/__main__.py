import sys

from adsentinel.cli import main

if len(sys.argv) == 1:                      # "python -m adsentinel" alone opens the window
    from adsentinel.ui import launch
    sys.exit(launch())
sys.exit(main())
