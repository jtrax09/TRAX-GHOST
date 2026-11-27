"""Unified CLI and direct command engine for TRAX GHOST."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from rich.console import Console
from rich.table import Table

from ghost.cli.interactive import run_interactive_loop
from ghost.cli.theme import create_console
from ghost.core.bootstrap import AppContext
from ghost.core.constants import APP_NAME, APP_VERSION, DEVELOPER
from ghost.core.models import ModuleResult
from ghost.core.validators import ValidationError
from ghost.integrations.http_client import OfflineModeError
from ghost.utils.platform_info import get_system_summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trax-ghost",
        description=f"{APP_NAME} v{APP_VERSION} — Advanced Cybersecurity Framework ({DEVELOPER})",
    )
    parser.add_argument("--offline", action="store_true", help="Force offline-first operation")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Output result as JSON")
    sub = parser.add_subparsers(dest="command")

    # system info
    p_sys = sub.add_parser("system", help="System information")
    p_sys.add_subparsers(dest="subcommand").add_parser("info", help="Show system details")

    # network info
    p_net = sub.add_parser("network", help="Network intelligence")
    p_net_sub = p_net.add_subparsers(dest="subcommand")
    p_net_info = p_net_sub.add_parser("info", help="Show local network interfaces & gateway")
    p_net_info.add_argument("--host", default="", help="Optional connectivity check host")
    p_net_info.add_argument("--discover", default="", help="Authorized private CIDR to discover")

    # subdomains
    p_sub = sub.add_parser("subdomains", help="Subdomain intelligence")
    p_sub_s = p_sub.add_subparsers(dest="subcommand")
    p_sub_enum = p_sub_s.add_parser("enum", help="Enumerate authorized subdomains")
    p_sub_enum.add_argument("domain")
    p_sub_enum.add_argument("--passive", action="store_true")
    p_sub_enum.add_argument("--export", default="")

    # ip lookup
    p_ip = sub.add_parser("ip", help="IP lookup")
    p_ip_s = p_ip.add_subparsers(dest="subcommand")
    p_ip_lk = p_ip_s.add_parser("lookup", help="Inspect IP address")
    p_ip_lk.add_argument("ip", nargs="?", default="")
    p_ip_lk.add_argument("--no-geo", action="store_true")

    # file toolkit
    p_files = sub.add_parser("files", help="File toolkit")
    p_files_s = p_files.add_subparsers(dest="subcommand")
    p_files_i = p_files_s.add_parser("inspect", help="Inspect file or directory")
    p_files_i.add_argument("path")
    p_files_i.add_argument("--expected-hash", default="")
    p_files_i.add_argument("--compare", default="")

    # authorized port scanner
    p_ports = sub.add_parser("ports", help="Authorized port scanner")
    p_ports_s = p_ports.add_subparsers(dest="subcommand")
    p_ports_sc = p_ports_s.add_parser("scan", help="Scan authorized TCP ports")
    p_ports_sc.add_argument("target")
    p_ports_sc.add_argument("--ports", default="22,80,443,8080")

    # dns lookup
    p_dns = sub.add_parser("dns", help="DNS intelligence")
    p_dns_s = p_dns.add_subparsers(dest="subcommand")
    p_dns_lk = p_dns_s.add_parser("lookup", help="Query DNS records")
    p_dns_lk.add_argument("domain")
    p_dns_lk.add_argument("--export", default="")

    # website check
    p_web = sub.add_parser("website", help="Website security")
    p_web_s = p_web.add_subparsers(dest="subcommand")
    p_web_chk = p_web_s.add_parser("check", help="Check website TLS, status & headers")
    p_web_chk.add_argument("url")

    # phishing analyze
    p_phish = sub.add_parser("phishing", help="Phishing intelligence")
    p_phish_s = p_phish.add_subparsers(dest="subcommand")
    p_phish_an = p_phish_s.add_parser("analyze", help="Analyze suspicious URL defensibly")
    p_phish_an.add_argument("url")
    p_phish_an.add_argument("--redirects", action="store_true")

    # malware analyze
    p_mal = sub.add_parser("malware", help="Static malware analysis")
    p_mal_s = p_mal.add_subparsers(dest="subcommand")
    p_mal_an = p_mal_s.add_parser("analyze", help="Static non-executing file analysis")
    p_mal_an.add_argument("file")
    p_mal_an.add_argument("--yara", default="")

    # crypto hash / check
    p_cry = sub.add_parser("crypto", help="Cryptography lab")
    p_cry_s = p_cry.add_subparsers(dest="subcommand")
    p_cry_hash = p_cry_s.add_parser("hash", help="Hash a file")
    p_cry_hash.add_argument("file")
    p_cry_txt = p_cry_s.add_parser("hash-text", help="Hash text")
    p_cry_txt.add_argument("text")
    p_cry_pw = p_cry_s.add_parser("password", help="Assess password strength")
    p_cry_pw.add_argument("password")

    # wifi
    p_wifi = sub.add_parser("wifi", help="Wi-Fi diagnostics")
    p_wifi.add_subparsers(dest="subcommand").add_parser("info", help="Check Wi-Fi interfaces")

    # forensics
    p_for = sub.add_parser("forensics", help="Digital forensics")
    p_for_s = p_for.add_subparsers(dest="subcommand")
    p_for_in = p_for_s.add_parser("inspect", help="Read-only evidence inspection")
    p_for_in.add_argument("file")
    p_for_in.add_argument("--baseline", default="")
    p_for_in.add_argument("--case-id", default="CASE-001")

    # api
    p_api = sub.add_parser("api", help="API security")
    p_api_s = p_api.add_subparsers(dest="subcommand")
    p_api_chk = p_api_s.add_parser("check", help="Inspect API endpoint security")
    p_api_chk.add_argument("url")

    # monitor
    sub.add_parser("monitor", help="System telemetry snapshot")

    # reports
    p_rep = sub.add_parser("reports", help="Report generator")
    p_rep_s = p_rep.add_subparsers(dest="subcommand")
    p_rep_s.add_parser("list", help="List generated reports")
    p_rep_gen = p_rep_s.add_parser("generate", help="Generate report from scan ID")
    p_rep_gen.add_argument("--scan-id", type=int, default=None)
    p_rep_gen.add_argument("--format", choices=["html", "json", "txt"], default="html")

    # history
    p_hist = sub.add_parser("history", help="Scan history")
    p_hist_s = p_hist.add_subparsers(dest="subcommand")
    p_hist_l = p_hist_s.add_parser("list", help="List scan history")
    p_hist_l.add_argument("--module", default="")
    p_hist_l.add_argument("--search", default="")
    p_hist_v = p_hist_s.add_parser("view", help="View scan record")
    p_hist_v.add_argument("scan_id", type=int)
    p_hist_d = p_hist_s.add_parser("delete", help="Delete scan record")
    p_hist_d.add_argument("scan_id", type=int)

    # plugins
    p_plug = sub.add_parser("plugins", help="Plugin manager")
    p_plug_s = p_plug.add_subparsers(dest="subcommand")
    p_plug_s.add_parser("list", help="List discovered plugins")
    p_plug_app = p_plug_s.add_parser("approve", help="Approve a plugin")
    p_plug_app.add_argument("plugin_id")
    p_plug_en = p_plug_s.add_parser("enable", help="Enable an approved plugin")
    p_plug_en.add_argument("plugin_id")
    p_plug_dis = p_plug_s.add_parser("disable", help="Disable a plugin")
    p_plug_dis.add_argument("plugin_id")

    # settings
    p_set = sub.add_parser("settings", help="Settings & DB backup")
    p_set_s = p_set.add_subparsers(dest="subcommand")
    p_set_s.add_parser("view", help="View current settings")
    p_set_s.add_parser("backup", help="Backup SQLite database")

    # updates & help
    sub.add_parser("updates", help="Check local/remote version status")
    sub.add_parser("help", help="Show TRAX GHOST help")

    # osint
    p_osint = sub.add_parser("osint", help="Advanced OSINT Intelligence Engine")
    p_osint_s = p_osint.add_subparsers(dest="subcommand")
    p_osint_s.add_parser("dashboard", help="Show OSINT dashboard statistics")
    p_osint_s.add_parser("engines", help="List OSINT engines and availability")
    p_osint_run = p_osint_s.add_parser("run", help="Run OSINT investigation")
    p_osint_run.add_argument("category")
    p_osint_run.add_argument("target")
    p_osint_run.add_argument("--engines", default="", help="Comma-separated engine IDs")
    p_osint_s.add_parser("history", help="List OSINT investigation history")
    p_osint_rep = p_osint_s.add_parser("report", help="Export OSINT report")
    p_osint_rep.add_argument("--investigation-id", type=int, default=None)
    p_osint_rep.add_argument("--format", choices=["html", "json", "csv", "txt"], default="html")
    p_osint_srv = p_osint_s.add_parser("serve", help="Start FastAPI OSINT API server")
    p_osint_srv.add_argument("--host", default="127.0.0.1")
    p_osint_srv.add_argument("--port", type=int, default=8000)

    return parser


def _print_result(res: ModuleResult, console: Console, json_output: bool) -> None:
    if json_output:
        print(json.dumps(res.to_dict(), indent=2, default=str))
        return
    tbl = Table(title=f"{res.module_name} — {res.target}", border_style="#00ff88", expand=True)
    tbl.add_column("Field", style="cyan", width=20)
    tbl.add_column("Value", style="white")
    tbl.add_row("Summary", res.summary)
    tbl.add_row("Status", f"{res.status} ({res.duration_ms} ms)")
    if res.scan_id:
        tbl.add_row("Scan ID", f"#{res.scan_id}")
    if res.online_sources_used:
        tbl.add_row("Online Sources", ", ".join(res.online_sources_used))
    if res.findings:
        tbl.add_row(
            "Findings",
            "\n".join(f"[{f.severity.value}] {f.title}: {f.description}" for f in res.findings),
        )
    if res.warnings:
        tbl.add_row("Warnings", "\n".join(res.warnings))
    if res.errors:
        tbl.add_row("Errors", "\n".join(res.errors))
    console.print(tbl)


def dispatch_command(
    ctx: AppContext,
    argv: list[str],
    console: Console,
) -> ModuleResult | int | None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.offline:
        ctx.config.set("offline_mode", True, persist=False)

    cmd = args.command
    if not cmd:
        return None

    res: ModuleResult | None = None

    if cmd == "system":
        sys_info = get_system_summary()
        res = ModuleResult(
            module_id="system",
            module_name="SYSTEM INFO",
            target=sys_info["hostname"],
            summary=f"{APP_NAME} v{APP_VERSION} on {sys_info['platform']} (Python {sys_info['python_version']})",
            data=sys_info,
        )
    elif cmd == "network":
        mod = ctx.registry.get("network")
        res = mod.run(target=getattr(args, "host", ""), discover_cidr=getattr(args, "discover", ""))
    elif cmd == "subdomains":
        mod = ctx.registry.get("subdomains")
        res = mod.run(
            domain=args.domain,
            use_passive=getattr(args, "passive", False),
            export_path=getattr(args, "export", ""),
        )
    elif cmd == "ip":
        mod = ctx.registry.get("iplookup")
        res = mod.run(ip=getattr(args, "ip", ""), include_geo=not getattr(args, "no_geo", False))
    elif cmd == "files":
        mod = ctx.registry.get("files")
        res = mod.run(
            path=args.path,
            expected_hash=getattr(args, "expected_hash", ""),
            compare_path=getattr(args, "compare", ""),
        )
    elif cmd == "ports":
        mod = ctx.registry.get("ports")
        res = mod.run(target=args.target, ports=args.ports)
    elif cmd == "dns":
        mod = ctx.registry.get("dns")
        res = mod.run(domain=args.domain, export_path=getattr(args, "export", ""))
    elif cmd == "website":
        mod = ctx.registry.get("website")
        res = mod.run(url=args.url)
    elif cmd == "phishing":
        mod = ctx.registry.get("phishing")
        res = mod.run(url=args.url, check_redirects=getattr(args, "redirects", False))
    elif cmd == "malware":
        mod = ctx.registry.get("malware")
        res = mod.run(file_path=args.file, yara_rule_path=getattr(args, "yara", ""))
    elif cmd == "crypto":
        mod = ctx.registry.get("crypto")
        subc = getattr(args, "subcommand", "hash")
        if subc == "hash":
            res = mod.run(action="hash_file", target=args.file)
        elif subc == "hash-text":
            res = mod.run(action="hash_text", text=args.text)
        elif subc == "password":
            res = mod.run(action="password_check", text=args.password)
    elif cmd == "wifi":
        res = ctx.registry.get("wifi").run()
    elif cmd == "forensics":
        res = ctx.registry.get("forensics").run(
            evidence_path=args.file,
            baseline_sha256=getattr(args, "baseline", ""),
            case_id=getattr(args, "case_id", "CASE-001"),
        )
    elif cmd == "api":
        res = ctx.registry.get("api").run(url=args.url)
    elif cmd == "monitor":
        res = ctx.registry.get("monitor").run()
    elif cmd == "reports":
        subc = getattr(args, "subcommand", "list") or "list"
        if subc == "generate":
            res = ctx.registry.get("reports").run(
                action="generate", scan_id=args.scan_id, fmt=args.format
            )
        else:
            res = ctx.registry.get("reports").run(action="list")
    elif cmd == "history":
        subc = getattr(args, "subcommand", "list") or "list"
        mod = ctx.registry.get("history")
        if subc == "view":
            res = mod.run(action="view", scan_id=args.scan_id)
        elif subc == "delete":
            res = mod.run(action="delete", scan_id=args.scan_id)
        else:
            res = mod.run(
                action="list",
                module_filter=getattr(args, "module", ""),
                search=getattr(args, "search", ""),
            )
    elif cmd == "plugins":
        subc = getattr(args, "subcommand", "list") or "list"
        mod = ctx.registry.get("plugins")
        if subc == "approve":
            res = mod.run(action="approve", plugin_id=args.plugin_id, approve=True)
        elif subc in {"enable", "disable"}:
            res = mod.run(action=subc, plugin_id=args.plugin_id)
        else:
            res = mod.run(action="list")
    elif cmd == "settings":
        subc = getattr(args, "subcommand", "view") or "view"
        res = ctx.registry.get("settings").run(action=subc)
    elif cmd == "updates":
        res = ctx.registry.get("updates").run()
    elif cmd == "help":
        res = ctx.registry.get("help").run()
    elif cmd == "osint":
        subc = getattr(args, "subcommand", "dashboard") or "dashboard"
        if subc == "serve":
            import uvicorn
            uvicorn.run("ghost.osint.api.app:app", host=args.host, port=args.port, reload=False)
            return 0
        mod = ctx.registry.get("osint")
        if subc == "run":
            engs = [x.strip() for x in args.engines.split(",") if x.strip()] or None
            res = mod.run(action="run", category=args.category, target=args.target, engines=engs)
        elif subc == "report":
            res = mod.run(
                action="report",
                investigation_id=getattr(args, "investigation_id", None),
                fmt=args.format,
            )
        else:
            res = mod.run(action=subc)

    if res is not None:
        _print_result(res, console, args.json_output)
    return res


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    console = create_console()
    ctx = AppContext()

    if not args_list:
        return run_interactive_loop(ctx, dispatch_command, console=console)

    # Allow `--offline` without subcommand to enter interactive offline mode
    if args_list == ["--offline"]:
        ctx.config.set("offline_mode", True, persist=False)
        return run_interactive_loop(ctx, dispatch_command, console=console)

    try:
        dispatch_command(ctx, args_list, console)
        return 0
    except (ValidationError, OfflineModeError, ValueError, FileNotFoundError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        return 2
    except Exception as exc:
        console.print(f"[bold red]Unexpected Error:[/bold red] {exc}")
        return 1
