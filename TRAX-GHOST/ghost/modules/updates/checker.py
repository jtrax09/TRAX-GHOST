"""Module 20: Update Checker — local build status & optional remote release check."""

from __future__ import annotations

import time
from typing import Any

from rich.console import Console
from rich.table import Table

from ghost.core.constants import APP_NAME, APP_VERSION, DEVELOPER
from ghost.core.models import ModuleResult
from ghost.integrations.update_service import check_remote_release
from ghost.modules.base import BaseModule


class UpdateCheckerModule(BaseModule):
    module_id = "updates"
    menu_number = 20
    name = "UPDATE CHECKER"
    description = "Verify installed version, schema version & optional release status"
    supports_report = False

    def run(self, save: bool = False, **kwargs: Any) -> ModuleResult:
        t0 = time.perf_counter()
        manifest_url = str(self.config.get("update_manifest_url", ""))
        offline = self.config.offline_mode or not bool(self.config.get("enable_update_checks", True))
        remote = check_remote_release(
            manifest_url,
            offline_mode=offline,
            timeout=float(self.config.get("http_timeout_seconds", 6.0)),
        )
        self.db.update_integration_status("update_checker", remote.get("status", "checked"))
        return ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=APP_NAME,
            summary=f"{APP_NAME} v{APP_VERSION} ({remote.get('status')})",
            data={
                "app_name": APP_NAME,
                "developer": DEVELOPER,
                "installed_version": APP_VERSION,
                "schema_version": self.db.get_schema_version(),
                "remote_check": remote,
            },
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    def run_interactive(self, console: Console) -> ModuleResult | None:
        res = self.run()
        tbl = Table(title="Version & Update Status", border_style="green")
        tbl.add_column("Field", style="cyan")
        tbl.add_column("Value", style="white")
        tbl.add_row("Application", res.data["app_name"])
        tbl.add_row("Developer", res.data["developer"])
        tbl.add_row("Installed Version", res.data["installed_version"])
        tbl.add_row("DB Schema Version", str(res.data["schema_version"]))
        rc = res.data["remote_check"]
        tbl.add_row("Update Check Status", str(rc.get("status")))
        if rc.get("message"):
            tbl.add_row("Details", rc["message"])
        elif rc.get("latest_version"):
            tbl.add_row("Latest Version", str(rc["latest_version"]))
        console.print(tbl)
        return res
