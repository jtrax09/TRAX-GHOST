"""Base module contract for all TRAX GHOST modules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

from rich.console import Console

from ghost.core.models import ModuleResult

if TYPE_CHECKING:
    from ghost.core.config import ConfigManager
    from ghost.database.db import DatabaseManager


class BaseModule(ABC):
    """Abstract base class shared by built-in and plugin modules."""

    module_id: str = ""
    menu_number: int = -1
    name: str = ""
    description: str = ""
    supports_report: bool = True

    def __init__(self, config: ConfigManager, db: DatabaseManager) -> None:
        self.config = config
        self.db = db

    @abstractmethod
    def run(self, **kwargs: Any) -> ModuleResult:
        """Execute module programmatically (used by CLI, interactive UI, and tests)."""

    @abstractmethod
    def run_interactive(self, console: Console) -> ModuleResult | None:
        """Prompt for parameters via Rich console and run the module."""
