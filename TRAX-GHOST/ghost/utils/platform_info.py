"""Cross-platform OS, Termux, and terminal capability detection."""

from __future__ import annotations

import os
import platform
import shutil
import socket
import sys
from typing import Any


def detect_environment() -> str:
    """Detect Windows 11, Android Termux, or Linux/Unix environment."""
    if os.environ.get("TERMUX_VERSION") or os.path.exists("/data/data/com.termux"):
        return "Android Termux"
    sys_name = platform.system()
    if sys_name == "Windows":
        rel = platform.release()
        try:
            build = int(platform.version().split(".")[-1])
        except (ValueError, IndexError):
            build = 0
        if rel == "10" and build >= 22000:
            return "Windows 11"
        return f"Windows {rel}"
    if sys_name == "Linux":
        return "Linux"
    return sys_name or "Unknown OS"


def get_system_summary() -> dict[str, Any]:
    cols, lines = shutil.get_terminal_size(fallback=(100, 30))
    return {
        "platform": detect_environment(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
        "python_version": sys.version.split()[0],
        "hostname": socket.gethostname(),
        "terminal_width": cols,
        "terminal_height": lines,
        "is_narrow": cols < 96,
    }
