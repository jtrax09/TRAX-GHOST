"""Module 16: Scan History — search, filter, view, export & delete SQLite scan records."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

from ghost.core.models import ModuleResult
from ghost.core.validators import ValidationError
from ghost.modules.base import BaseModule


class ScanHistoryModule(BaseModule):
    module_id = "history"
    menu_number = 16
    name = "SCAN HISTORY"
    description = "Browse, search, filter, view, export and delete SQLite assessment history"

    def run(
        self,
        action: str = "list",
        module_filter: str = "",
        search: str = "",
        scan_id: int | None = None,
        export_path: str = "",
        limit: int = 50,
        save: bool = False,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        if action == "list":
            rows = self.db.list_scans(
                module_id=module_filter or None,
                search=search or None,
                limit=limit,
            )
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target="sqlite-history",
                summary=f"Retrieved {len(rows)} historical scan record(s)",
                data={"scans": rows},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        if action == "view":
            if scan_id is None:
                raise ValidationError("scan_id is required to view a record.")
            rec = self.db.get_scan(scan_id)
            if not rec:
                raise ValidationError(f"Scan record #{scan_id} not found.")
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=f"scan:{scan_id}",
                summary=f"Scan #{scan_id}: {rec['module_name']} -> {rec['target']}",
                data={"scan": rec},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        if action == "delete":
            if scan_id is None:
                raise ValidationError("scan_id is required to delete a record.")
            deleted = self.db.delete_scan(scan_id)
            if not deleted:
                raise ValidationError(f"Scan record #{scan_id} not found.")
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=f"scan:{scan_id}",
                summary=f"Deleted scan record #{scan_id}",
                data={"deleted_id": scan_id},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        if action == "export":
            rows = self.db.list_scans(
                module_id=module_filter or None,
                search=search or None,
                limit=limit,
            )
            detailed = [self.db.get_scan(int(r["id"])) for r in rows]
            out = Path(export_path) if export_path else self.config.reports_dir / "history_export.json"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(detailed, indent=2, default=str), encoding="utf-8")
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=str(out),
                summary=f"Exported {len(detailed)} historical record(s) to {out}",
                data={"export_path": str(out), "count": len(detailed)},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        raise ValidationError(f"Unsupported history action: {action}")

    def run_interactive(self, console: Console) -> ModuleResult | None:
        action = Prompt.ask("History action", choices=["list", "view", "delete", "export"], default="list")
        if action == "list":
            mod = Prompt.ask("Filter by module ID (leave blank for all)", default="")
            q = Prompt.ask("Search keyword (leave blank for all)", default="")
            res = self.run(action="list", module_filter=mod, search=q)
            tbl = Table(title="Scan History", border_style="green")
            tbl.add_column("ID", style="magenta")
            tbl.add_column("Module", style="cyan")
            tbl.add_column("Target", style="white")
            tbl.add_column("Findings", style="yellow")
            tbl.add_column("Summary", style="green")
            for row in res.data["scans"]:
                tbl.add_row(str(row["id"]), row["module_id"], row["target"], str(row["findings_count"]), row["summary"])
            console.print(tbl)
            return res
        if action == "view":
            sid = IntPrompt.ask("Enter Scan ID to view")
            res = self.run(action="view", scan_id=sid)
            console.print_json(json.dumps(res.data["scan"].get("result", res.data["scan"]), default=str))
            return res
        if action == "delete":
            sid = IntPrompt.ask("Enter Scan ID to delete")
            if not Confirm.ask(f"Confirm deletion of scan #{sid}?", default=False):
                return None
            return self.run(action="delete", scan_id=sid)
        out = Prompt.ask("Export JSON path", default=str(self.config.reports_dir / "history_export.json"))
        return self.run(action="export", export_path=out)
