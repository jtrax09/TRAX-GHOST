#!/usr/bin/env python3
"""TRAX GHOST v1.0.0 — Main Entry Point (Interactive & Direct CLI)."""

from __future__ import annotations

import sys

from ghost.cli.commands import main

if __name__ == "__main__":
    sys.exit(main())
