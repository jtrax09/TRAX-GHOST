"""Module 1: Network Intelligence — interfaces, gateways, connectivity & LAN discovery."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import time
from typing import Any

import psutil
from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import ValidationError, validate_cidr, validate_host
from ghost.modules.base import BaseModule


class NetworkIntelligenceModule(BaseModule):
    module_id = "network"
    menu_number = 1
    name = "NETWORK INTELLIGENCE"
    description = "Local IP, interfaces, default gateway, connectivity & authorized LAN discovery"

    def _get_interfaces(self) -> list[dict[str, Any]]:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        io_counters = psutil.net_io_counters(pernic=True)
        interfaces: list[dict[str, Any]] = []
        for iface, addr_list in addrs.items():
            st = stats.get(iface)
            io = io_counters.get(iface)
            ipv4: list[str] = []
            ipv6: list[str] = []
            mac = ""
            for a in addr_list:
                if a.family == socket.AF_INET:
                    ipv4.append(f"{a.address}/{a.netmask}" if a.netmask else a.address)
                elif a.family == socket.AF_INET6:
                    ipv6.append(a.address.split("%")[0])
                elif hasattr(psutil, "AF_LINK") and a.family == psutil.AF_LINK:
                    mac = a.address
                elif a.family == getattr(socket, "AF_PACKET", -1):
                    mac = a.address
            interfaces.append(
                {
                    "name": iface,
                    "is_up": bool(st.isup) if st else False,
                    "speed_mbps": st.speed if st else 0,
                    "mtu": st.mtu if st else 0,
                    "mac": mac,
                    "ipv4": ipv4,
                    "ipv6": ipv6,
                    "bytes_sent": io.bytes_sent if io else 0,
                    "bytes_recv": io.bytes_recv if io else 0,
                }
            )
        return interfaces

    def _get_default_gateway(self) -> str:
        sys_name = platform.system()
        try:
            if sys_name == "Linux":
                route_file = "/proc/net/route"
                try:
                    with open(route_file, "r", encoding="utf-8") as fh:
                        for line in fh.readlines()[1:]:
                            fields = line.strip().split()
                            if (
                                len(fields) >= 3
                                and fields[1] == "00000000"
                                and fields[2] != "00000000"
                            ):
                                raw = int(fields[2], 16)
                                gw = socket.inet_ntoa(raw.to_bytes(4, "little"))
                                return f"{gw} ({fields[0]})"
                except OSError:
                    pass
                out = subprocess.run(
                    ["ip", "route", "show", "default"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                if out.returncode == 0 and out.stdout.strip():
                    return out.stdout.strip().splitlines()[0]
            elif sys_name == "Windows":
                out = subprocess.run(
                    ["route", "print", "0.0.0.0"],
                    capture_output=True,
                    text=True,
                    timeout=4,
                )
                match = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out.stdout)
                if match:
                    return match.group(1)
        except (OSError, subprocess.SubprocessError):
            pass
        return "Unavailable (restricted or not configured)"

    def _connectivity_check(self, host: str, port: int = 443, timeout: float = 2.0) -> dict[str, Any]:
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                latency = round((time.perf_counter() - start) * 1000, 2)
                return {"host": host, "port": port, "reachable": True, "latency_ms": latency}
        except OSError as exc:
            return {"host": host, "port": port, "reachable": False, "error": str(exc)}

    def _discover_local_hosts(self, cidr: str, timeout: float = 0.25, max_hosts: int = 64) -> list[dict[str, Any]]:
        net = validate_cidr(cidr)
        if not net.is_private:
            raise ValidationError(
                "Local discovery is restricted to private/authorized RFC1918 or loopback subnets."
            )
        hosts = list(net.hosts())[:max_hosts]
        active: list[dict[str, Any]] = []
        probe_ports = (80, 443, 22, 445)
        for ip in hosts:
            ip_str = str(ip)
            responded_port = None
            for port in probe_ports:
                sock = socket.socket(socket.AF_INET if ip.version == 4 else socket.AF_INET6, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                try:
                    if sock.connect_ex((ip_str, port)) == 0:
                        responded_port = port
                        break
                except OSError:
                    pass
                finally:
                    sock.close()
            if responded_port is not None:
                try:
                    rdns = socket.gethostbyaddr(ip_str)[0]
                except OSError:
                    rdns = ""
                active.append({"ip": ip_str, "port": responded_port, "hostname": rdns})
        return active

    def run(
        self,
        action: str = "info",
        target: str = "",
        discover_cidr: str = "",
        save: bool = True,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        interfaces = self._get_interfaces()
        gateway = self._get_default_gateway()
        hostname = socket.gethostname()
        try:
            primary_ip = socket.gethostbyname(hostname)
        except OSError:
            primary_ip = "127.0.0.1"

        findings: list[Finding] = []
        recommendations: list[str] = []
        connectivity: list[dict[str, Any]] = []
        discovered_hosts: list[dict[str, Any]] = []
        errors: list[str] = []

        if action in ("connectivity", "full") or target:
            check_target = validate_host(target) if target else "1.1.1.1"
            if self.config.offline_mode and not target:
                connectivity.append(
                    self._connectivity_check("127.0.0.1", 80, timeout=1.0)
                )
            else:
                port = 53 if check_target in {"1.1.1.1", "8.8.8.8"} else 443
                connectivity.append(self._connectivity_check(check_target, port, timeout=2.5))
                if not connectivity[-1]["reachable"]:
                    connectivity.append(self._connectivity_check(check_target, 80, timeout=2.5))

        if discover_cidr:
            try:
                discovered_hosts = self._discover_local_hosts(discover_cidr)
            except ValidationError as exc:
                errors.append(str(exc))

        up_count = sum(1 for i in interfaces if i["is_up"])
        if up_count == 0:
            findings.append(
                Finding(
                    title="No active network interfaces detected",
                    severity=Severity.MEDIUM,
                    description="All enumerated network interfaces are currently down.",
                    recommendation="Verify network adapter status and OS network service.",
                )
            )
        else:
            findings.append(
                Finding(
                    title=f"Enumerated {len(interfaces)} network interface(s) ({up_count} UP)",
                    severity=Severity.INFO,
                    description=f"Primary host {hostname} resolves to {primary_ip}; gateway: {gateway}.",
                    evidence=", ".join(i["name"] for i in interfaces if i["is_up"]),
                )
            )

        if discovered_hosts:
            findings.append(
                Finding(
                    title=f"Local authorized discovery found {len(discovered_hosts)} responsive host(s)",
                    severity=Severity.INFO,
                    description=f"Scanned private subnet {discover_cidr}.",
                    evidence=", ".join(h["ip"] for h in discovered_hosts[:10]),
                )
            )

        recommendations.append(
            "Disable unused network interfaces and verify unexpected listeners on local subnets."
        )

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=discover_cidr or target or hostname,
            status="completed" if not errors else "completed_with_warnings",
            summary=f"{len(interfaces)} interfaces ({up_count} UP), primary IP {primary_ip}, gateway: {gateway}",
            data={
                "hostname": hostname,
                "primary_ip": primary_ip,
                "default_gateway": gateway,
                "interfaces": interfaces,
                "connectivity": connectivity,
                "discovered_hosts": discovered_hosts,
            },
            findings=findings,
            recommendations=recommendations,
            errors=errors,
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="network", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        console.print("[bold cyan]Network Intelligence Options[/bold cyan]")
        check_host = Prompt.ask("Connectivity test host (leave blank for interface audit)", default="")
        cidr = ""
        if Confirm.ask("Run authorized private-subnet discovery?", default=False):
            cidr = Prompt.ask("Enter private CIDR (e.g., 192.168.1.0/24 or 127.0.0.0/30)")
        res = self.run(
            action="full" if check_host else "info",
            target=check_host,
            discover_cidr=cidr,
        )
        table = Table(title="Network Interfaces", border_style="green")
        table.add_column("Interface", style="cyan")
        table.add_column("Status")
        table.add_column("IPv4", style="white")
        table.add_column("MAC", style="magenta")
        for iface in res.data["interfaces"]:
            status_txt = "[green]UP[/green]" if iface["is_up"] else "[red]DOWN[/red]"
            table.add_row(
                iface["name"],
                status_txt,
                ", ".join(iface["ipv4"]) or "-",
                iface["mac"] or "-",
            )
        console.print(table)
        return res
