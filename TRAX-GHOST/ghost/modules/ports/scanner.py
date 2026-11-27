"""Module 5: Authorized Port Scanner — rate-limited TCP connect verification."""

from __future__ import annotations

import errno
import socket
import time
from typing import Any

from rich.console import Console
from rich.progress import Progress
from rich.prompt import Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import validate_host, validate_port_spec
from ghost.modules.base import BaseModule


COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


class AuthorizedPortScannerModule(BaseModule):
    module_id = "ports"
    menu_number = 5
    name = "AUTHORIZED PORT SCANNER"
    description = "Authorized TCP connect checks with timeouts and rate limits"

    def _check_port(self, host: str, port: int, timeout: float) -> tuple[str, float]:
        t0 = time.perf_counter()
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return "unknown", 0.0

        family, socktype, proto, _, sockaddr = infos[0]
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(timeout)
        try:
            code = sock.connect_ex(sockaddr)
            elapsed = round((time.perf_counter() - t0) * 1000, 2)
            if code == 0:
                return "open", elapsed
            if code in (errno.ECONNREFUSED, 10061):
                return "closed", elapsed
            if code in (errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH, 10060):
                return "filtered", elapsed
            return "closed", elapsed
        except socket.timeout:
            return "filtered", round((time.perf_counter() - t0) * 1000, 2)
        except OSError:
            return "unknown", round((time.perf_counter() - t0) * 1000, 2)
        finally:
            sock.close()

    def run(
        self,
        target: str,
        ports: str = "22,80,443,8080",
        timeout: float | None = None,
        rate_limit_ms: int | None = None,
        save: bool = True,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        clean_host = validate_host(target)
        max_ports = int(self.config.get("max_ports_per_scan", 1024))
        port_list = validate_port_spec(ports, max_ports=max_ports)
        conn_timeout = (
            timeout
            if timeout is not None
            else float(self.config.get("port_scan_timeout_seconds", 1.0))
        )
        delay_s = (
            rate_limit_ms
            if rate_limit_ms is not None
            else int(self.config.get("port_scan_rate_limit_ms", 10))
        ) / 1000.0

        results: list[dict[str, Any]] = []
        for idx, port in enumerate(port_list):
            status, latency = self._check_port(clean_host, port, conn_timeout)
            results.append(
                {
                    "port": port,
                    "service": COMMON_SERVICES.get(port, "tcp"),
                    "state": status,
                    "latency_ms": latency,
                }
            )
            if delay_s > 0 and idx < len(port_list) - 1:
                time.sleep(delay_s)

        open_ports = [r for r in results if r["state"] == "open"]
        filtered_ports = [r for r in results if r["state"] == "filtered"]
        findings: list[Finding] = []
        if open_ports:
            findings.append(
                Finding(
                    title=f"{len(open_ports)} open TCP port(s) detected on {clean_host}",
                    severity=Severity.INFO,
                    description="Verify each open port corresponds to an authorized, hardened service.",
                    evidence=", ".join(f"{r['port']}/{r['service']}" for r in open_ports),
                    recommendation="Close unneeded ports at host firewall and restrict management ports.",
                )
            )
        else:
            findings.append(
                Finding(
                    title=f"No open TCP ports detected in scanned range on {clean_host}",
                    severity=Severity.INFO,
                    description=f"Checked {len(results)} port(s); {len(filtered_ports)} filtered.",
                )
            )

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=clean_host,
            summary=f"Scanned {len(results)} port(s) on {clean_host}: {len(open_ports)} open, {len(filtered_ports)} filtered",
            data={
                "host": clean_host,
                "ports_checked": len(results),
                "open_count": len(open_ports),
                "results": results,
            },
            findings=findings,
            recommendations=[
                "Only expose required services and enforce TLS or VPN for administrative ports."
            ],
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="host", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        host = Prompt.ask("Enter authorized target host or IP", default="127.0.0.1")
        ports = Prompt.ask("Enter port list/range (e.g., 22,80,443 or 8000-8010)", default="22,80,443,8080")
        with Progress(transient=True, console=console) as progress:
            progress.add_task(f"[cyan]Scanning {host}...", total=None)
            res = self.run(target=host, ports=ports)
        table = Table(title=f"Port Scan Results — {res.target}", border_style="green")
        table.add_column("Port", style="cyan")
        table.add_column("Service", style="white")
        table.add_column("State")
        table.add_column("Latency", style="magenta")
        for r in res.data["results"]:
            color = {"open": "green", "closed": "red", "filtered": "yellow"}.get(r["state"], "white")
            table.add_row(str(r["port"]), r["service"], f"[{color}]{r['state'].upper()}[/{color}]", f"{r['latency_ms']} ms")
        console.print(table)
        return res
