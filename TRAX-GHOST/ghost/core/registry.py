"""Module and plugin registry for TRAX GHOST."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghost.core.config import ConfigManager
    from ghost.database.db import DatabaseManager
    from ghost.modules.base import BaseModule


class ModuleRegistry:
    """Central registry mapping menu numbers and command IDs to module instances."""

    def __init__(self, config: ConfigManager, db: DatabaseManager) -> None:
        self.config = config
        self.db = db
        self._modules: dict[str, BaseModule] = {}
        self._by_menu: dict[int, BaseModule] = {}

    def register(self, module: BaseModule) -> None:
        self._modules[module.module_id] = module
        if module.menu_number >= 0:
            self._by_menu[module.menu_number] = module

    def unregister(self, module_id: str) -> None:
        mod = self._modules.pop(module_id, None)
        if mod and mod.menu_number in self._by_menu:
            self._by_menu.pop(mod.menu_number, None)

    def get(self, module_id: str) -> BaseModule | None:
        return self._modules.get(module_id)

    def get_by_menu(self, number: int) -> BaseModule | None:
        return self._by_menu.get(number)

    def all_modules(self) -> list[BaseModule]:
        return list(self._modules.values())

    def menu_modules(self) -> list[BaseModule]:
        return [self._by_menu[k] for k in sorted(self._by_menu)]
