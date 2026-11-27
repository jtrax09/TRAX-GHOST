"""Interactive shell loop for TRAX GHOST."""

from __future__ import annotations

import shlex
from typing import Callable

from rich.console import Console
from rich.prompt import Prompt

from ghost.cli.theme import create_console
from ghost.cli.ui import render_dashboard
from ghost.core.bootstrap import AppContext
from ghost.core.models import ModuleResult
from ghost.core.validators import ValidationError
from ghost.integrations.http_client import OfflineModeError


def run_interactive_loop(
    ctx: AppContext,
    direct_dispatch: Callable[[AppContext, list[str], Console], ModuleResult | int | None],
    console: Console | None = None,
) -> int:
    con = console or create_console()
    last_result: ModuleResult | None = None
    active_mod = ""

    while True:
        db_ok = True
        try:
            recent = ctx.db.list_scans(limit=5)
        except Exception:
            recent = []
            db_ok = False

        render_dashboard(
            con,
            offline_mode=ctx.config.offline_mode,
            db_ok=db_ok,
            last_result=last_result,
            recent_scans=recent,
            active_module_id=active_mod,
        )

        try:
            raw = Prompt.ask("[bold #00ff88]trax-ghost[/bold #00ff88] [magenta]>[/magenta]", console=con).strip()
        except (EOFError, KeyboardInterrupt):
            con.print("\n[cyan]Exiting TRAX GHOST cleanly.[/cyan]")
            return 0

        if not raw:
            continue

        if raw.lower() in {"0", "exit", "quit", "q"}:
            con.print("[bold #00ff88]Session closed. Stay secure — TRAX TECHNOLOGIES.[/bold #00ff88]")
            return 0

        if raw.isdigit():
            menu_num = int(raw)
            mod = ctx.registry.get_by_menu(menu_num)
            if mod is None:
                con.print(f"[red]Invalid menu selection: {menu_num}[/red]")
                continue
            active_mod = mod.module_id
            try:
                res = mod.run_interactive(con)
                if res is not None:
                    last_result = res
            except (ValidationError, OfflineModeError, ValueError, FileNotFoundError) as exc:
                con.print(f"[bold red]Error:[/bold red] {exc}")
            except Exception as exc:
                con.print(f"[bold red]Module execution failed:[/bold red] {exc}")
            Prompt.ask("\n[dim]Press Enter to return to dashboard[/dim]", default="", console=con)
            continue

        # Direct command syntax inside interactive prompt
        try:
            tokens = shlex.split(raw)
        except ValueError as exc:
            con.print(f"[red]Command parse error: {exc}[/red]")
            continue

        try:
            outcome = direct_dispatch(ctx, tokens, con)
            if isinstance(outcome, ModuleResult):
                last_result = outcome
                active_mod = outcome.module_id
        except (ValidationError, OfflineModeError, ValueError, FileNotFoundError) as exc:
            con.print(f"[bold red]Error:[/bold red] {exc}")
        except SystemExit:
            pass
        except Exception as exc:
            con.print(f"[bold red]Command failed:[/bold red] {exc}")
        Prompt.ask("\n[dim]Press Enter to continue[/dim]", default="", console=con)
