"""Executable entry point for `python -m threatlens_agent` and PyInstaller."""

import sys

from threatlens_agent.cli import main

if __name__ == "__main__":
    sys.exit(main())
