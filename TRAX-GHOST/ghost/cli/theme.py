"""Rich terminal theme and console factory for TRAX GHOST."""

from __future__ import annotations

from rich.console import Console
from rich.theme import Theme

GHOST_THEME = Theme(
    {
        "ghost.bg": "on black",
        "ghost.primary": "bold #00ff88",
        "ghost.secondary": "bold cyan",
        "ghost.accent": "bold magenta",
        "ghost.warning": "bold yellow",
        "ghost.error": "bold red",
        "ghost.text": "white",
        "ghost.muted": "bright_black",
    }
)


def create_console() -> Console:
    return Console(theme=GHOST_THEME, style="white on black")
