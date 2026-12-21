#!/usr/bin/env python3
"""KiCad 9/10/11 IPC API plugin entrypoint for Calligraphy EDA 0-DRC Autorouter."""

import os
import sys

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

try:
    from .calligraphy_action_plugin import run_ipc_plugin
except ImportError:
    from calligraphy_action_plugin import run_ipc_plugin


def main() -> int:
    res = run_ipc_plugin()
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
