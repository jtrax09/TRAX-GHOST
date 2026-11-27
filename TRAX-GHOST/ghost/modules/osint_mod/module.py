"""Module 21: Advanced OSINT Intelligence Engine CLI Integration."""

from __future__ import annotations

import time
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

from ghost.core.models import Finding, ModuleResult, Severity
from ghost.modules.base import BaseModule
from ghost.osint.db.repository import OSINTRepository
from ghost.osint.db.session import OSINTDatabase
from ghost.osint.engine_manager import EngineManager
from ghost.osint.orchestrator import InvestigationOrchestrator
from ghost.osint.reports import export_osint_report


OSINT_MAIN_MENU: list[tuple[str, str]] = [
    ("01", "USERNAME INTELLIGENCE"),
    ("02", "DOMAIN INTELLIGENCE"),
    ("03", "EMAIL SECURITY INTELLIGENCE"),
    ("04", "WEBSITE INTELLIGENCE"),
    ("05", "URL REPUTATION"),
    ("06", "IMAGE INTELLIGENCE"),
    ("07", "DIGITAL EVIDENCE"),
    ("08", "IP INTELLIGENCE"),
    ("09", "DNS INTELLIGENCE"),
    ("10", "NETWORK INTELLIGENCE"),
    ("11", "LINK ANALYSIS"),
    ("12", "COMBINED OSINT INVESTIGATION"),
    ("13", "INVESTIGATION HISTORY"),
    ("14", "REPORT GENERATOR"),
    ("15", "ENGINE MANAGER"),
    ("16", "API CONFIGURATION"),
    ("00", "BACK"),
]

SUBMENUS: dict[str, tuple[str, str, list[tuple[str, str, str]]]] = {
    "01": (
        "USERNAME INTELLIGENCE",
        "username",
        [
            ("01", "Sherlock", "sherlock"),
            ("02", "Maigret", "maigret"),
            ("03", "WhatsMyName", "whatsmyname"),
            ("04", "Blackbird", "blackbird"),
            ("05", "Social Analyzer", "social_analyzer"),
            ("06", "Combined Username Search", "__combined__"),
            ("07", "Previous Investigations", "__history__"),
            ("08", "Export Results", "__export__"),
        ],
    ),
    "02": (
        "DOMAIN INTELLIGENCE",
        "domain",
        [
            ("01", "theHarvester", "theharvester"),
            ("02", "OWASP Amass", "amass"),
            ("03", "Subfinder", "subfinder"),
            ("04", "DNSx", "dnsx"),
            ("05", "crt.sh", "crtsh"),
            ("06", "ICANN Lookup", "icann_lookup"),
            ("07", "WHOIS", "whois"),
            ("08", "Combined Domain Search", "__combined__"),
            ("09", "Previous Investigations", "__history__"),
        ],
    ),
    "03": (
        "EMAIL SECURITY INTELLIGENCE",
        "email",
        [
            ("01", "Have I Been Pwned", "hibp"),
            ("02", "Holehe", "holehe"),
            ("03", "Epieos", "epieos"),
            ("04", "GHunt", "ghunt"),
            ("05", "Combined Email Security Audit", "__combined__"),
            ("06", "Previous Investigations", "__history__"),
        ],
    ),
    "04": (
        "WEBSITE INTELLIGENCE",
        "website",
        [
            ("01", "VirusTotal", "virustotal"),
            ("02", "urlscan.io", "urlscan"),
            ("03", "Wayback Machine", "wayback"),
            ("04", "DNSDumpster", "dnsdumpster"),
            ("05", "SecurityTrails", "securitytrails"),
            ("06", "Combined Website Search", "__combined__"),
        ],
    ),
    "05": (
        "URL REPUTATION",
        "url",
        [
            ("01", "URLhaus", "urlhaus"),
            ("02", "VirusTotal", "virustotal"),
            ("03", "urlscan.io", "urlscan"),
            ("04", "Wayback Machine", "wayback"),
            ("05", "Combined URL Check", "__combined__"),
        ],
    ),
    "06": (
        "IMAGE INTELLIGENCE",
        "image",
        [
            ("01", "ExifTool", "exiftool"),
            ("02", "Google Lens", "google_lens"),
            ("03", "TinEye", "tineye"),
            ("04", "Combined Image Analysis", "__combined__"),
        ],
    ),
    "07": (
        "DIGITAL EVIDENCE",
        "evidence",
        [
            ("01", "InVID-WeVerify", "invid_weverify"),
            ("02", "ArchiveWeb.page", "archiveweb"),
            ("03", "ExifTool Custody", "exiftool"),
            ("04", "Previous Evidence Records", "__history__"),
        ],
    ),
    "08": (
        "IP INTELLIGENCE",
        "ip",
        [
            ("01", "Shodan", "shodan"),
            ("02", "Censys", "censys"),
            ("03", "GreyNoise", "greynoise"),
            ("04", "IPinfo", "ipinfo"),
            ("05", "Combined IP Search", "__combined__"),
        ],
    ),
    "09": (
        "DNS INTELLIGENCE",
        "dns",
        [
            ("01", "DNSx", "dnsx"),
            ("02", "DNSViz", "dnsviz"),
            ("03", "crt.sh", "crtsh"),
            ("04", "Combined DNS Audit", "__combined__"),
        ],
    ),
    "10": (
        "NETWORK INTELLIGENCE",
        "network",
        [
            ("01", "RIPEstat", "ripestat"),
            ("02", "Shodan", "shodan"),
            ("03", "IPinfo", "ipinfo"),
            ("04", "GreyNoise", "greynoise"),
            ("05", "Combined Network Search", "__combined__"),
        ],
    ),
    "11": (
        "LINK ANALYSIS",
        "link",
        [
            ("01", "Gephi (GEXF Export)", "gephi"),
            ("02", "Maltego (CSV Export)", "maltego"),
            ("03", "Combined Graph Export", "__combined__"),
        ],
    ),
}


class OSINTIntelligenceModule(BaseModule):
    module_id = "osint"
    menu_number = 21
    name = "OSINT INTELLIGENCE"
    description = "Advanced OSINT Intelligence Engine (35 adapters, normalized DB & reporting)"

    def _context(self) -> tuple[OSINTDatabase, OSINTRepository, EngineManager, InvestigationOrchestrator]:
        odb = OSINTDatabase(db_path=self.config.db_path, root_dir=self.config.root_dir)
        repo = OSINTRepository(odb)
        em = EngineManager(self.config, repo)
        orch = InvestigationOrchestrator(self.config, repo, em)
        return odb, repo, em, orch

    def run(
        self,
        action: str = "dashboard",
        category: str = "",
        target: str = "",
        engines: list[str] | None = None,
        investigation_id: int | None = None,
        fmt: str = "html",
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        _, repo, em, orch = self._context()
        em.check_all(sync_db=True)

        if action == "dashboard":
            stats = repo.get_dashboard_stats()
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target="osint-dashboard",
                summary=(
                    f"Investigations: {stats['total_investigations']} "
                    f"(Completed {stats['completed_investigations']}, Failed {stats['failed_investigations']}) | "
                    f"Engines Ready: {stats['installed_engines']}/{stats['engines_total']}"
                ),
                data=stats,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        if action == "engines":
            avail = [a.to_dict() for a in em.check_all(sync_db=True)]
            ready = sum(1 for a in avail if a["status"] == "ready")
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target="engine-manager",
                summary=f"{ready}/{len(avail)} OSINT engines ready",
                data={"engines": avail, "count": len(avail), "ready": ready},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        if action == "run":
            inv = orch.create_and_validate(
                category=category,
                target=target,
                engine_ids=engines,
            )
            res = orch.run_investigation(int(inv["id"]))
            findings = [
                Finding(
                    title=f["finding_title"],
                    severity=Severity.INFO,
                    description=f["summary"] or f["error_or_limitation"],
                    evidence=f["evidence_reference"],
                    source=f["engine_name"],
                )
                for f in res.get("findings", [])[:25]
            ]
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=res["target"],
                summary=res["summary"],
                data=res,
                findings=findings,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        if action == "history":
            rows = repo.list_investigations(category=category or None, limit=30)
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target="osint-history",
                summary=f"Retrieved {len(rows)} OSINT investigation(s)",
                data={"investigations": rows},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        if action == "report":
            if investigation_id is None:
                latest = repo.list_investigations(limit=1)
                if not latest:
                    raise ValueError("No OSINT investigations found to export.")
                investigation_id = int(latest[0]["id"])
            rec = export_osint_report(
                repo,
                investigation_id=investigation_id,
                fmt=fmt,
                reports_dir=self.config.reports_dir,
            )
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=rec["file_path"],
                summary=f"Exported OSINT {fmt.upper()} report #{rec['id']} -> {rec['file_path']}",
                data=rec,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        raise ValueError(f"Unsupported OSINT action: {action}")

    def _render_master_dashboard(self, console: Console, repo: OSINTRepository) -> None:
        stats = repo.get_dashboard_stats()
        grid = Table(title="TRAX GHOST -> OSINT INTELLIGENCE", border_style="#00ff88", expand=True)
        grid.add_column("Metric", style="cyan")
        grid.add_column("Value", style="white")
        grid.add_row("Total Investigations", str(stats["total_investigations"]))
        grid.add_row("Completed Investigations", f"[green]{stats['completed_investigations']}[/green]")
        grid.add_row("Failed / Cancelled", f"[red]{stats['failed_investigations']}[/red]")
        grid.add_row("Installed / Ready Engines", f"[#00ff88]{stats['installed_engines']} / {stats['engines_total']}[/#00ff88]")
        grid.add_row("Missing Dependencies", f"[yellow]{stats['missing_dependencies']}[/yellow]")
        grid.add_row("API Keys Configured", f"{stats['configured_apis']} / {stats['total_api_providers']}")
        grid.add_row("Available OSINT Reports", str(stats["available_reports"]))
        console.print(grid)

        menu_tbl = Table(title="OSINT INTELLIGENCE MENU", border_style="cyan", expand=True)
        menu_tbl.add_column("Option", style="magenta", width=6)
        menu_tbl.add_column("Category", style="#00ff88")
        for code, label in OSINT_MAIN_MENU:
            menu_tbl.add_row(f"[{code}]", label)
        console.print(menu_tbl)

    def _run_submenu(
        self,
        console: Console,
        code: str,
        repo: OSINTRepository,
        em: EngineManager,
        orch: InvestigationOrchestrator,
    ) -> ModuleResult | None:
        title, category, entries = SUBMENUS[code]
        last_res: ModuleResult | None = None
        while True:
            tbl = Table(title=title, border_style="cyan", expand=True)
            tbl.add_column("Option", style="magenta", width=6)
            tbl.add_column("Engine / Action", style="#00ff88")
            tbl.add_column("Status", style="white")
            for sub_code, label, eid in entries:
                if eid.startswith("__"):
                    status_str = "action"
                else:
                    eng = em.get(eid)
                    av = eng.check_availability() if eng else None
                    status_str = av.status.value if av else "unknown"
                tbl.add_row(f"[{sub_code}]", label, status_str)
            tbl.add_row("[00]", "BACK", "")
            console.print(tbl)

            choice = Prompt.ask(f"{title} >", default="00").strip().zfill(2)
            if choice == "00":
                return last_res

            matched = next((e for e in entries if e[0] == choice), None)
            if not matched:
                console.print("[red]Invalid option.[/red]")
                continue

            _, label, eid = matched
            if eid == "__history__":
                rows = repo.list_investigations(category=category, limit=15)
                htbl = Table(title=f"Previous {category.upper()} Investigations", border_style="green")
                htbl.add_column("ID", style="magenta")
                htbl.add_column("Target", style="cyan")
                htbl.add_column("Status", style="white")
                htbl.add_column("Summary", style="green")
                for r in rows:
                    htbl.add_row(str(r["id"]), r["target"], r["status"], r["summary"])
                console.print(htbl)
                continue

            if eid == "__export__":
                rows = repo.list_investigations(category=category, limit=5)
                if not rows:
                    console.print("[yellow]No investigations to export yet.[/yellow]")
                    continue
                inv_id = IntPrompt.ask("Investigation ID", default=int(rows[0]["id"]))
                fmt = Prompt.ask("Format", choices=["html", "json", "csv", "txt"], default="html")
                rep = export_osint_report(repo, investigation_id=inv_id, fmt=fmt, reports_dir=self.config.reports_dir)
                console.print(f"[green]Exported report:[/green] {rep['file_path']}")
                continue

            prompt_label = (
                "Enter investigation ID"
                if category == "link"
                else f"Enter authorized {category} target"
            )
            target = Prompt.ask(prompt_label)
            selected_engines = (
                [e.engine_id for e in em.compatible_engines(category)]
                if eid == "__combined__"
                else [eid]
            )
            if eid == "__combined__" and not Confirm.ask(
                f"Run {len(selected_engines)} compatible engines on {target!r}?", default=True
            ):
                continue

            inv = orch.create_and_validate(
                category=category,
                target=target,
                engine_ids=selected_engines,
            )
            res = orch.run_investigation(int(inv["id"]))
            ftbl = Table(title=f"OSINT Results — {res['target']}", border_style="#00ff88")
            ftbl.add_column("Engine", style="cyan")
            ftbl.add_column("Status", style="magenta")
            ftbl.add_column("Confidence", style="yellow")
            ftbl.add_column("Finding", style="white")
            for f in res.get("findings", [])[:25]:
                ftbl.add_row(
                    ", ".join(f.get("sources") or [f["engine_name"]]),
                    f["verification_status"],
                    f["confidence_level"],
                    f["finding_title"],
                )
            console.print(ftbl)
            last_res = ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=res["target"],
                summary=res["summary"],
                data=res,
            )

    def run_interactive(self, console: Console) -> ModuleResult | None:
        _, repo, em, orch = self._context()
        last_res: ModuleResult | None = None

        while True:
            em.check_all(sync_db=True)
            self._render_master_dashboard(console, repo)
            choice = Prompt.ask("[bold #00ff88]osint[/bold #00ff88] [magenta]>[/magenta]", default="00").strip().zfill(2)
            if choice == "00":
                return last_res
            if choice in SUBMENUS:
                sub_res = self._run_submenu(console, choice, repo, em, orch)
                if sub_res:
                    last_res = sub_res
            elif choice == "12":
                cat = Prompt.ask(
                    "Category",
                    choices=["username", "domain", "email", "website", "url", "image", "evidence", "ip", "dns", "network", "link"],
                    default="domain",
                )
                target = Prompt.ask(f"Authorized {cat} target")
                compat = em.compatible_engines(cat)
                console.print(f"[cyan]Compatible engines:[/cyan] {', '.join(e.engine_id for e in compat)}")
                raw_eng = Prompt.ask("Engines (comma-separated, blank for all compatible)", default="")
                sel = [x.strip() for x in raw_eng.split(",") if x.strip()] or [e.engine_id for e in compat]
                if Confirm.ask(f"Confirm execution of {sel} on {target!r}?", default=True):
                    last_res = self.run(action="run", category=cat, target=target, engines=sel)
                    console.print(f"[green]{last_res.summary}[/green]")
            elif choice == "13":
                last_res = self.run(action="history")
                htbl = Table(title="OSINT Investigation History", border_style="green")
                htbl.add_column("ID", style="magenta")
                htbl.add_column("Category", style="cyan")
                htbl.add_column("Target", style="white")
                htbl.add_column("Status", style="yellow")
                htbl.add_column("Summary", style="green")
                for r in last_res.data["investigations"]:
                    htbl.add_row(str(r["id"]), r["category"], r["target"], r["status"], r["summary"])
                console.print(htbl)
            elif choice == "14":
                inv_id = IntPrompt.ask("Investigation ID")
                fmt = Prompt.ask("Format", choices=["html", "json", "csv", "txt"], default="html")
                last_res = self.run(action="report", investigation_id=inv_id, fmt=fmt)
                console.print(f"[green]{last_res.summary}[/green]")
            elif choice == "15":
                last_res = self.run(action="engines")
                etbl = Table(title="OSINT Engine Manager", border_style="cyan", expand=True)
                etbl.add_column("ID", style="cyan")
                etbl.add_column("Name", style="white")
                etbl.add_column("Category", style="magenta")
                etbl.add_column("Status", style="yellow")
                etbl.add_column("License", style="green")
                for e in last_res.data["engines"]:
                    etbl.add_row(e["engine_id"], e["name"], e["category"], e["status"], e["license_name"])
                console.print(etbl)
            elif choice == "16":
                providers = repo.list_api_settings()
                ptbl = Table(title="OSINT API Configuration", border_style="cyan")
                ptbl.add_column("Provider", style="cyan")
                ptbl.add_column("Env Var", style="white")
                ptbl.add_column("Configured", style="green")
                ptbl.add_column("Enabled", style="magenta")
                for p in providers:
                    ptbl.add_row(p["provider"], p["env_var_name"], f"{p['configured']} ({p['source']})", str(p["enabled"]))
                console.print(ptbl)
                prov = Prompt.ask("Provider to update (blank to skip)", default="")
                if prov:
                    key_val = Prompt.ask(f"API key for {prov} (stored encrypted)", password=True)
                    repo.set_api_key(prov, api_key=key_val, enabled=True)
                    console.print(f"[green]Updated encrypted API configuration for {prov}.[/green]")
            else:
                console.print("[red]Invalid OSINT menu option.[/red]")
