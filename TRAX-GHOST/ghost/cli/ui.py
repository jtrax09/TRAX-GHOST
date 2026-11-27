"""Responsive Rich dashboard UI (two-column desktop & stacked Termux layout)."""

from __future__ import annotations

import shutil
from typing import Any

from rich.columns import Columns
from rich.console import Console, RenderableType
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ghost.core.constants import (
    APP_NAME,
    APP_VERSION,
    ASCII_LOGO,
    COMPACT_LOGO,
    DEVELOPER,
    MENU_ITEMS,
    TAGLINE,
)
from ghost.core.models import ModuleResult
from ghost.utils.platform_info import get_system_summary


def build_header_panel(
    *,
    offline_mode: bool,
    db_ok: bool,
    terminal_width: int,
) -> Panel:
    sys_info = get_system_summary()
    logo_text = ASCII_LOGO if terminal_width >= 88 else COMPACT_LOGO
    mode_badge = "[yellow]OFFLINE[/yellow]" if offline_mode else "[#00ff88]ONLINE-READY[/#00ff88]"
    db_badge = "[#00ff88]SQLITE OK[/#00ff88]" if db_ok else "[red]DB WARN[/red]"
    status_line = (
        f"[cyan]{APP_NAME} v{APP_VERSION}[/cyan]  |  "
        f"[magenta]{DEVELOPER}[/magenta]  |  "
        f"[white]{TAGLINE}[/white]\n"
        f"OS: [white]{sys_info['platform']}[/white]  |  "
        f"Mode: {mode_badge}  |  DB: {db_badge}  |  "
        f"Cols: [cyan]{terminal_width}[/cyan]"
    )
    content = Text.from_markup(f"[bold #00ff88]{logo_text}[/bold #00ff88]\n{status_line}")
    return Panel(
        content,
        border_style="#00ff88",
        style="white on black",
        padding=(0, 1),
    )


def build_menu_panel(active_module_id: str = "") -> Panel:
    table = Table(
        show_header=False,
        box=None,
        padding=(0, 1),
        expand=True,
    )
    table.add_column("Num", style="bold magenta", width=5, no_wrap=True)
    table.add_column("Module", style="bold #00ff88")
    for num, title, mod_id, _ in MENU_ITEMS:
        marker = ">" if mod_id == active_module_id else " "
        num_style = "bold red" if num == 0 else "bold magenta"
        title_style = "bold cyan" if mod_id == active_module_id else ("red" if num == 0 else "#00ff88")
        table.add_row(f"[{num_style}]{marker}[{num}][/{num_style}]", f"[{title_style}]{title}[/{title_style}]")
    return Panel(
        table,
        title="[bold cyan]MODULES[/bold cyan]",
        border_style="cyan",
        style="white on black",
    )


def build_result_panel(
    result: ModuleResult | None,
    recent_scans: list[dict[str, Any]],
) -> Panel:
    if result is None:
        sys_info = get_system_summary()
        overview = Table(show_header=False, box=None, expand=True)
        overview.add_column("Key", style="cyan", width=22)
        overview.add_column("Val", style="white")
        overview.add_row("Framework", f"{APP_NAME} v{APP_VERSION}")
        overview.add_row("Developer", DEVELOPER)
        overview.add_row("Environment", sys_info["platform"])
        overview.add_row("Python", sys_info["python_version"])
        overview.add_row("Hostname", sys_info["hostname"])
        overview.add_row("Recent Assessments", str(len(recent_scans)))

        history_tbl = Table(title="Recent SQLite Activity", border_style="magenta", expand=True)
        history_tbl.add_column("ID", style="magenta", width=5)
        history_tbl.add_column("Module", style="cyan", width=12)
        history_tbl.add_column("Target", style="white")
        history_tbl.add_column("Summary", style="#00ff88")
        for s in recent_scans[:5]:
            history_tbl.add_row(str(s["id"]), s["module_id"], str(s["target"])[:28], str(s["summary"])[:42])

        renderable: RenderableType = Columns([overview], expand=True)
        wrapper = Table.grid(expand=True)
        wrapper.add_row(renderable)
        if recent_scans:
            wrapper.add_row(history_tbl)
        else:
            wrapper.add_row(
                Text.from_markup(
                    "\n[cyan]Select a numbered module [1-20] or enter a direct command below.[/cyan]"
                )
            )
        return Panel(
            wrapper,
            title="[bold #00ff88]INTELLIGENCE CONSOLE[/bold #00ff88]",
            border_style="#00ff88",
            style="white on black",
        )

    grid = Table.grid(expand=True)
    header = Table(show_header=False, box=None, expand=True)
    header.add_column("K", style="cyan", width=16)
    header.add_column("V", style="white")
    header.add_row("Module", f"[bold #00ff88]{result.module_name}[/bold #00ff88]")
    header.add_row("Target", str(result.target))
    header.add_row("Status", f"[cyan]{result.status}[/cyan] ({result.duration_ms} ms)")
    header.add_row("Summary", result.summary)
    if result.scan_id:
        header.add_row("SQLite Scan ID", f"#{result.scan_id}")
    if result.online_sources_used:
        header.add_row("Online Sources", ", ".join(result.online_sources_used))
    grid.add_row(header)

    if result.findings:
        ftbl = Table(title="Findings", border_style="magenta", expand=True)
        ftbl.add_column("Severity", style="bold", width=10)
        ftbl.add_column("Title", style="cyan")
        ftbl.add_column("Description", style="white")
        for f in result.findings[:8]:
            sev = f.severity.value
            color = {"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "#00ff88", "INFO": "cyan"}.get(sev, "white")
            ftbl.add_row(f"[{color}]{sev}[/{color}]", f.title, f.description)
        grid.add_row(ftbl)

    if result.warnings:
        grid.add_row(Text.from_markup("\n[yellow]Warnings:[/yellow] " + " | ".join(result.warnings)))
    if result.errors:
        grid.add_row(Text.from_markup("\n[red]Errors:[/red] " + " | ".join(result.errors)))

    return Panel(
        grid,
        title=f"[bold #00ff88]RESULTS — {result.module_name}[/bold #00ff88]",
        border_style="#00ff88",
        style="white on black",
    )


def build_footer_panel() -> Panel:
    return Panel(
        Text.from_markup(
            "[bold cyan]Commands:[/bold cyan] Enter menu [magenta]0-20[/magenta] | "
            "or direct command e.g. [green]dns lookup example.com[/green], "
            "[green]monitor[/green], [green]history list[/green], [red]exit[/red]"
        ),
        border_style="magenta",
        style="white on black",
        padding=(0, 1),
    )


def render_dashboard(
    console: Console,
    *,
    offline_mode: bool,
    db_ok: bool,
    last_result: ModuleResult | None,
    recent_scans: list[dict[str, Any]],
    active_module_id: str = "",
) -> None:
    width, height = console.size
    is_wide = width >= 96

    header_panel = build_header_panel(
        offline_mode=offline_mode,
        db_ok=db_ok,
        terminal_width=width,
    )
    menu_panel = build_menu_panel(active_module_id=active_module_id)
    result_panel = build_result_panel(last_result, recent_scans)
    footer_panel = build_footer_panel()

    if is_wide and height >= 28:
        layout = Layout()
        layout.split_column(
            Layout(header_panel, name="top", size=11),
            Layout(name="body", ratio=1),
            Layout(footer_panel, name="bottom", size=3),
        )
        layout["body"].split_row(
            Layout(menu_panel, name="left", size=34),
            Layout(result_panel, name="right", ratio=1),
        )
        console.print(layout)
    else:
        # Stacked responsive layout for narrow Termux or compact terminal windows
        console.print(header_panel)
        console.print(menu_panel)
        console.print(result_panel)
        console.print(footer_panel)
