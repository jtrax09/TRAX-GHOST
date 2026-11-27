"""Module 14: System Monitor — CPU, RAM, disk, network, processes & live refresh."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

import psutil
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.modules.base import BaseModule
from ghost.utils.formatting import format_bytes
from ghost.utils.platform_info import get_system_summary


class SystemMonitorModule(BaseModule):
    module_id = "monitor"
    menu_number = 14
    name = "SYSTEM MONITOR"
    description = "CPU, RAM, disk, network stats, processes, uptime & live monitoring"

    def collect_snapshot(self, top_processes: int = 8) -> dict[str, Any]:
        cpu_pct = psutil.cpu_percent(interval=0.1)
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        net_io = psutil.net_io_counters()
        boot_ts = psutil.boot_time()
        uptime_s = max(0.0, time.time() - boot_ts)

        procs: list[dict[str, Any]] = []
        for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
            try:
                info = proc.info
                procs.append(
                    {
                        "pid": info.get("pid"),
                        "name": info.get("name") or "unknown",
                        "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 1),
                        "memory_percent": round(float(info.get("memory_percent") or 0.0), 2),
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        procs.sort(key=lambda p: (p["memory_percent"], p["cpu_percent"]), reverse=True)
        return {
            "system": get_system_summary(),
            "cpu_percent": cpu_pct,
            "cpu_cores": psutil.cpu_count(logical=True) or 1,
            "memory_total": mem.total,
            "memory_used": mem.used,
            "memory_percent": mem.percent,
            "disk_total": disk.total,
            "disk_used": disk.used,
            "disk_percent": disk.percent,
            "net_bytes_sent": net_io.bytes_sent,
            "net_bytes_recv": net_io.bytes_recv,
            "uptime_seconds": round(uptime_s, 1),
            "boot_time": datetime.fromtimestamp(boot_ts, tz=timezone.utc).isoformat(),
            "top_processes": procs[:top_processes],
        }

    def render_snapshot_table(self, snap: dict[str, Any]) -> Table:
        table = Table(title="System Telemetry Snapshot", border_style="green", expand=True)
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")
        sys_info = snap["system"]
        table.add_row("Platform", f"{sys_info['platform']} ({sys_info['architecture']})")
        table.add_row("CPU Usage", f"{snap['cpu_percent']}% ({snap['cpu_cores']} logical cores)")
        table.add_row(
            "Memory",
            f"{snap['memory_percent']}% ({format_bytes(snap['memory_used'])} / {format_bytes(snap['memory_total'])})",
        )
        table.add_row(
            "Disk (/)",
            f"{snap['disk_percent']}% ({format_bytes(snap['disk_used'])} / {format_bytes(snap['disk_total'])})",
        )
        table.add_row(
            "Network I/O",
            f"TX {format_bytes(snap['net_bytes_sent'])} | RX {format_bytes(snap['net_bytes_recv'])}",
        )
        hours, rem = divmod(int(snap["uptime_seconds"]), 3600)
        mins, secs = divmod(rem, 60)
        table.add_row("Uptime", f"{hours}h {mins}m {secs}s")
        return table

    def run(self, save: bool = True, **kwargs: Any) -> ModuleResult:
        t0 = time.perf_counter()
        snap = self.collect_snapshot()
        findings: list[Finding] = []
        if snap["memory_percent"] >= 90:
            findings.append(
                Finding(
                    title="High memory utilization detected",
                    severity=Severity.MEDIUM,
                    description=f"RAM usage is at {snap['memory_percent']}%.",
                    recommendation="Inspect high-memory processes and close unused services.",
                )
            )
        if snap["disk_percent"] >= 90:
            findings.append(
                Finding(
                    title="High disk utilization detected",
                    severity=Severity.MEDIUM,
                    description=f"Root filesystem usage is at {snap['disk_percent']}%.",
                    recommendation="Free disk space to avoid log or database write failures.",
                )
            )
        if not findings:
            findings.append(
                Finding(
                    title="System resources within nominal thresholds",
                    severity=Severity.INFO,
                    description=f"CPU {snap['cpu_percent']}%, RAM {snap['memory_percent']}%, Disk {snap['disk_percent']}%.",
                )
            )

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=snap["system"]["hostname"],
            summary=f"CPU {snap['cpu_percent']}% | RAM {snap['memory_percent']}% | Disk {snap['disk_percent']}%",
            data=snap,
            findings=findings,
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="system", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        live_mode = Confirm.ask("Enable live refresh view (5 cycles)?", default=False)
        if live_mode:
            interval = max(1, IntPrompt.ask("Refresh interval (seconds)", default=1))
            with Live(console=console, refresh_per_second=2) as live:
                for _ in range(5):
                    snap = self.collect_snapshot()
                    live.update(
                        Panel(
                            self.render_snapshot_table(snap),
                            title="[bold green]TRAX GHOST LIVE SYSTEM MONITOR[/bold green]",
                            border_style="cyan",
                        )
                    )
                    time.sleep(interval)
        res = self.run()
        console.print(self.render_snapshot_table(res.data))
        proc_table = Table(title="Top Processes (by Memory)", border_style="cyan")
        proc_table.add_column("PID", style="magenta")
        proc_table.add_column("Name", style="white")
        proc_table.add_column("MEM %", style="green")
        for p in res.data["top_processes"]:
            proc_table.add_row(str(p["pid"]), p["name"], f"{p['memory_percent']}%")
        console.print(proc_table)
        return res
