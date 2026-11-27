"""Module 18: Help — interactive & CLI command reference and authorized-use guidance."""

from __future__ import annotations

import time
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ghost.core.constants import MENU_ITEMS
from ghost.core.models import ModuleResult
from ghost.modules.base import BaseModule


CLI_EXAMPLES = [
    ("trax-ghost system info", "Display OS, Python, Termux & terminal environment"),
    ("trax-ghost network info", "Enumerate interfaces, gateways & connectivity"),
    ("trax-ghost dns lookup example.com", "Query A, AAAA, MX, NS, TXT, CNAME, SOA & DMARC"),
    ("trax-ghost website check https://example.com", "Check HTTP status, TLS certificate & headers"),
    ("trax-ghost crypto hash file.txt", "Compute SHA-256, SHA-512 & legacy SHA-1/MD5"),
    ("trax-ghost phishing analyze https://...", "Defensive URL risk & homograph analysis"),
    ("trax-ghost malware analyze file.bin", "Static non-executing file & YARA analysis"),
    ("trax-ghost history list", "List persisted SQLite scan history"),
    ("trax-ghost reports list", "List generated HTML/JSON/TXT reports"),
    ("trax-ghost plugins list", "Discover and validate installed plugins"),
    ("trax-ghost monitor", "Display CPU, RAM, disk, network & process telemetry"),
]


class HelpModule(BaseModule):
    module_id = "help"
    menu_number = 18
    name = "HELP"
    description = "Command reference, module documentation & authorized-use guidelines"
    supports_report = False

    def run(self, save: bool = False, **kwargs: Any) -> ModuleResult:
        t0 = time.perf_counter()
        return ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target="documentation",
            summary="TRAX GHOST CLI & Interactive Help Reference",
            data={
                "menu_items": [
                    {"number": num, "title": title, "id": mid, "description": desc}
                    for num, title, mid, desc in MENU_ITEMS
                ],
                "cli_examples": [{"command": c, "description": d} for c, d in CLI_EXAMPLES],
            },
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    def run_interactive(self, console: Console) -> ModuleResult | None:
        res = self.run()
        tbl = Table(title="Direct CLI Command Reference", border_style="cyan", expand=True)
        tbl.add_column("Command", style="green")
        tbl.add_column("Purpose", style="white")
        for item in res.data["cli_examples"]:
            tbl.add_row(item["command"], item["description"])
        console.print(tbl)
        console.print(
            Panel(
                "Authorized Defensive Use Only: Run network, subdomain, port, website, and API "
                "assessments strictly against systems you own or have explicit written authorization to test.",
                title="[bold yellow]Authorization Policy[/bold yellow]",
                border_style="yellow",
            )
        )
        return res
