#!/usr/bin/env python3
"""Zero-install CLI shim: `python killswitch.py <command>`."""

from __future__ import annotations

import sys

from agent_killswitch.core import main

if __name__ == "__main__":
    sys.exit(main())
