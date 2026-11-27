"""Tests for startup, module registration, menu navigation, responsive UI, and direct CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path

from rich.console import Console

from ghost.cli.commands import dispatch_command, main
from ghost.cli.interactive import run_interactive_loop
from ghost.cli.ui import render_dashboard
from ghost.core.bootstrap import AppContext
from ghost.core.constants import MENU_ITEMS
from ghost.core.validators import ValidationError


def test_all_menu_modules_registered(isolated_ctx: AppContext) -> None:
    expected_nums = {num for num, _, _, _ in MENU_ITEMS if num != 0}
    registered_nums = {m.menu_number for m in isolated_ctx.registry.menu_modules()}
    assert expected_nums == registered_nums
    assert len(expected_nums) == 21


def test_responsive_dashboard_wide_and_narrow(isolated_ctx: AppContext) -> None:
    buf = io.StringIO()
    con = Console(file=buf, width=120, force_terminal=True)
    render_dashboard(
        con,
        offline_mode=False,
        db_ok=True,
        last_result=None,
        recent_scans=[],
    )
    wide_out = buf.getvalue()
    assert "MODULES" in wide_out
    assert "TRAX GHOST" in wide_out

    buf_narrow = io.StringIO()
    con_narrow = Console(file=buf_narrow, width=60, force_terminal=True)
    render_dashboard(
        con_narrow,
        offline_mode=True,
        db_ok=True,
        last_result=None,
        recent_scans=[],
    )
    narrow_out = buf_narrow.getvalue()
    assert "OFFLINE" in narrow_out
    assert "TRAX GHOST v1.0.0" in narrow_out


def test_interactive_menu_exit_and_navigation(
    isolated_ctx: AppContext, monkeypatch
) -> None:
    inputs = iter(["18", "", "0"])
    monkeypatch.setattr("rich.prompt.Prompt.ask", lambda *a, **kw: next(inputs))
    buf = io.StringIO()
    con = Console(file=buf, width=100)
    code = run_interactive_loop(isolated_ctx, dispatch_command, console=con)
    assert code == 0
    assert "Session closed" in buf.getvalue()


def test_direct_cli_commands(isolated_ctx: AppContext, tmp_path: Path, capsys) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("trax-ghost-cli-test", encoding="utf-8")

    con = Console(file=io.StringIO(), width=100)

    res_sys = dispatch_command(isolated_ctx, ["system", "info"], con)
    assert res_sys is not None and res_sys.module_id == "system"

    res_net = dispatch_command(isolated_ctx, ["--offline", "network", "info"], con)
    assert res_net is not None and res_net.module_id == "network"

    res_crypto = dispatch_command(isolated_ctx, ["crypto", "hash", str(sample)], con)
    assert res_crypto is not None and "sha256" in res_crypto.data["hashes"]

    res_mon = dispatch_command(isolated_ctx, ["monitor"], con)
    assert res_mon is not None and "cpu_percent" in res_mon.data

    res_hist = dispatch_command(isolated_ctx, ["history", "list"], con)
    assert res_hist is not None and len(res_hist.data["scans"]) >= 2

    res_rep = dispatch_command(isolated_ctx, ["reports", "list"], con)
    assert res_rep is not None

    res_plug = dispatch_command(isolated_ctx, ["plugins", "list"], con)
    assert res_plug is not None and len(res_plug.data["plugins"]) >= 1


def test_cli_main_json_and_error_handling(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("TRAX_GHOST_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("TRAX_GHOST_REPORTS_DIR", str(tmp_path / "reports"))
    rc = main(["--offline", "--json", "system", "info"])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["module_id"] == "system"

    bad_rc = main(["ip", "lookup", "999.999.999.999"])
    assert bad_rc == 2
