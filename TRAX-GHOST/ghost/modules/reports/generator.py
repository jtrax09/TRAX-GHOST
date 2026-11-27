"""Module 15: Report Generator — HTML, JSON & TXT security report exports."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.prompt import IntPrompt, Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import ValidationError
from ghost.modules.base import BaseModule
from ghost.utils.export import build_report_payload, write_report_file


class ReportGeneratorModule(BaseModule):
    module_id = "reports"
    menu_number = 15
    name = "REPORT GENERATOR"
    description = "Generate HTML, JSON & TXT security assessment reports from SQLite history"

    def run(
        self,
        action: str = "generate",
        scan_id: int | None = None,
        fmt: str = "html",
        title: str = "",
        authorized_scope: str = "",
        output_dir: str = "",
        save: bool = False,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        if action == "list":
            reports = self.db.list_reports()
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target="reports",
                summary=f"{len(reports)} generated report(s) recorded",
                data={"reports": reports},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        scans = self.db.list_scans(limit=1) if scan_id is None else [self.db.get_scan(scan_id)]
        if not scans or scans[0] is None:
            raise ValidationError("No scan record found to generate a report from.")

        record = scans[0]
        if "result" not in record:
            record = self.db.get_scan(int(record["id"])) or record

        result_obj = record.get("result") or {}
        findings = result_obj.get("findings") or json.loads(record.get("findings_json") or "[]")
        recs = result_obj.get("recommendations") or json.loads(record.get("recommendations_json") or "[]")
        scope = authorized_scope or str(self.config.get("authorized_scope_notice", "Authorized assessment"))
        report_title = title or f"{record['module_name']} Assessment — {record['target']}"

        payload = build_report_payload(
            title=report_title,
            target=str(record["target"]),
            module_name=str(record["module_name"]),
            authorized_scope=scope,
            findings=findings,
            recommendations=recs,
            summary=str(record.get("summary", "")),
            raw_data=result_obj.get("data", {}),
        )

        target_dir = Path(output_dir) if output_dir else self.config.reports_dir
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        base_name = f"trax_ghost_scan_{record['id']}_{record['module_id']}_{ts}"
        out_path = write_report_file(target_dir, base_name, fmt, payload)

        report_id = self.db.save_report_record(
            title=report_title,
            fmt=fmt,
            file_path=str(out_path),
            scan_id=int(record["id"]),
            authorized_scope=scope,
        )
        record_event(self.db, "INFO", self.module_id, f"Generated {fmt.upper()} report: {out_path}")

        return ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=str(out_path),
            summary=f"Exported {fmt.upper()} report #{report_id} -> {out_path}",
            data={
                "report_id": report_id,
                "scan_id": record["id"],
                "format": fmt.lower(),
                "file_path": str(out_path),
                "title": report_title,
            },
            findings=[
                Finding(
                    title=f"Report exported ({fmt.upper()})",
                    severity=Severity.INFO,
                    description=f"Saved to {out_path}",
                    evidence=str(out_path),
                )
            ],
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    def run_interactive(self, console: Console) -> ModuleResult | None:
        recent = self.db.list_scans(limit=10)
        if not recent:
            console.print("[yellow]No scan history available yet. Run a module first.[/yellow]")
            return None
        tbl = Table(title="Recent Scans", border_style="cyan")
        tbl.add_column("ID", style="magenta")
        tbl.add_column("Module", style="cyan")
        tbl.add_column("Target", style="white")
        tbl.add_column("Summary", style="green")
        for s in recent:
            tbl.add_row(str(s["id"]), s["module_id"], s["target"], s["summary"])
        console.print(tbl)
        scan_id = IntPrompt.ask("Select Scan ID", default=int(recent[0]["id"]))
        fmt = Prompt.ask("Select report format", choices=["html", "json", "txt"], default="html")
        scope = Prompt.ask("Authorized scope note", default=str(self.config.get("authorized_scope_notice")))
        res = self.run(scan_id=scan_id, fmt=fmt, authorized_scope=scope)
        console.print(f"[bold green]Report saved:[/bold green] {res.data['file_path']}")
        return res
