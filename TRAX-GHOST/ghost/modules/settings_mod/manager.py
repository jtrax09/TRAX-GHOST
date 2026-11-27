"""Module 19: Settings — runtime configuration, offline mode & database backup/restore."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import ModuleResult
from ghost.core.validators import ValidationError
from ghost.modules.base import BaseModule


class SettingsModule(BaseModule):
    module_id = "settings"
    menu_number = 19
    name = "SETTINGS"
    description = "Configure offline mode, timeouts, scope notices & SQLite backup/restore"
    supports_report = False

    def run(
        self,
        action: str = "view",
        key: str = "",
        value: Any = None,
        backup_path: str = "",
        save: bool = False,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        if action == "view":
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target="config",
                summary="Loaded current TRAX GHOST configuration",
                data={
                    "config": self.config.all(),
                    "db_integrity": self.db.check_integrity(),
                },
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        if action == "set":
            if not key:
                raise ValidationError("Configuration key cannot be empty.")
            self.config.set(key, value)
            self.db.set_setting(key, value)
            record_event(self.db, "INFO", self.module_id, f"Updated setting {key}={value!r}")
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=key,
                summary=f"Updated {key} = {value!r}",
                data={"key": key, "value": value},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        if action == "backup":
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            dest = Path(backup_path) if backup_path else self.config.backup_dir / f"trax_ghost_{ts}.db"
            written = self.db.backup(dest)
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=str(written),
                summary=f"Database backed up to {written}",
                data={"backup_path": str(written)},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        if action == "restore":
            if not backup_path:
                raise ValidationError("backup_path is required to restore database.")
            self.db.restore(backup_path)
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=backup_path,
                summary=f"Database restored cleanly from {backup_path}",
                data={"restored_from": backup_path, "integrity": self.db.check_integrity()},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        raise ValidationError(f"Unsupported settings action: {action}")

    def run_interactive(self, console: Console) -> ModuleResult | None:
        res = self.run(action="view")
        tbl = Table(title="Current Settings & Database Status", border_style="cyan")
        tbl.add_column("Setting", style="cyan")
        tbl.add_column("Value", style="white")
        for k, v in sorted(res.data["config"].items()):
            tbl.add_row(k, str(v))
        tbl.add_row("DB Integrity OK", str(res.data["db_integrity"]["ok"]))
        tbl.add_row("Schema Version", str(res.data["db_integrity"]["schema_version"]))
        console.print(tbl)

        action = Prompt.ask(
            "Settings action",
            choices=["done", "toggle_offline", "set_timeout", "backup", "restore"],
            default="done",
        )
        if action == "done":
            return res
        if action == "toggle_offline":
            return self.run(action="set", key="offline_mode", value=not self.config.offline_mode)
        if action == "set_timeout":
            val = float(Prompt.ask("HTTP timeout seconds", default=str(self.config.get("http_timeout_seconds", 8.0))))
            return self.run(action="set", key="http_timeout_seconds", value=val)
        if action == "backup":
            return self.run(action="backup")
        path = Prompt.ask("Enter backup .db file path to restore")
        if Confirm.ask("Overwrite active SQLite database from backup?", default=False):
            return self.run(action="restore", backup_path=path)
        return None
