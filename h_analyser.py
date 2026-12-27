#!/usr/bin/env python3
"""
h_analyser.py - standalone front-end for Universal Memory Diagnostics v2.2.

The implementation lives in toolbelt.py so both tools stay in sync:
  python h_analyser.py <log(s)> [--json report.json] [--csv findings.csv]

For other commands see toolbelt.py --help; for this analyzer inside the main
tool use:
  python toolbelt.py memdiag <log(s)> ...
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from toolbelt import umd_main

if __name__ == "__main__":
    sys.exit(umd_main())
