"""Configuration management for TRAX GHOST."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def get_project_root() -> Path:
    return Path(__file__).resolve().parents[2]


class ConfigManager:
    """Loads default configuration, user overrides, and environment settings."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self.root_dir = (root_dir or get_project_root()).resolve()
        self.default_config_path = self.root_dir / "config" / "default_config.json"
        self.user_config_path = self.root_dir / "config" / "user_config.json"
        self._data: dict[str, Any] = {}
        self.reload()

    def reload(self) -> None:
        defaults: dict[str, Any] = {}
        if self.default_config_path.exists():
            defaults = json.loads(self.default_config_path.read_text(encoding="utf-8"))
        user_cfg: dict[str, Any] = {}
        if self.user_config_path.exists():
            try:
                user_cfg = json.loads(self.user_config_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                user_cfg = {}

        merged = {**defaults, **user_cfg}

        # Environment variable overrides for runtime flexibility & testing
        if os.environ.get("TRAX_GHOST_OFFLINE") in {"1", "true", "TRUE", "yes"}:
            merged["offline_mode"] = True
        if os.environ.get("TRAX_GHOST_DB_PATH"):
            merged["db_path"] = os.environ["TRAX_GHOST_DB_PATH"]
        if os.environ.get("TRAX_GHOST_REPORTS_DIR"):
            merged["reports_dir"] = os.environ["TRAX_GHOST_REPORTS_DIR"]

        self._data = merged

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def set(self, key: str, value: Any, persist: bool = True) -> None:
        self._data[key] = value
        if persist:
            self.save_user_config()

    def all(self) -> dict[str, Any]:
        return dict(self._data)

    def save_user_config(self) -> None:
        self.user_config_path.parent.mkdir(parents=True, exist_ok=True)
        self.user_config_path.write_text(
            json.dumps(self._data, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    def resolve_path(self, key: str, default_rel: str) -> Path:
        raw = str(self.get(key, default_rel))
        path = Path(raw)
        if not path.is_absolute():
            path = self.root_dir / path
        return path

    @property
    def db_path(self) -> Path:
        path = self.resolve_path("db_path", "data/trax_ghost.db")
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def reports_dir(self) -> Path:
        path = self.resolve_path("reports_dir", "reports")
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def plugins_dir(self) -> Path:
        path = self.resolve_path("plugins_dir", "plugins")
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def backup_dir(self) -> Path:
        path = self.resolve_path("backup_dir", "data/backups")
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def offline_mode(self) -> bool:
        return bool(self.get("offline_mode", False))
