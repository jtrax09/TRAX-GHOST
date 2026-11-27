"""Module 3: IP Lookup — validation, classification, local & optional external enrichment."""

from __future__ import annotations

import socket
import time
from typing import Any

from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import validate_ip
from ghost.integrations.ip_intel import fetch_ip_geolocation, fetch_public_ip
from ghost.modules.base import BaseModule


class IPLookupModule(BaseModule):
    module_id = "iplookup"
    menu_number = 3
    name = "IP LOOKUP"
    description = "IP validation, private/public classification, rDNS & optional geolocation"

    def run(
        self,
        ip: str = "",
        include_geo: bool = True,
        save: bool = True,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        target_str = ip.strip()
        online_sources: list[str] = []
        warnings: list[str] = []

        if not target_str:
            # Inspect local IP and optional public IP
            hostname = socket.gethostname()
            try:
                target_str = socket.gethostbyname(hostname)
            except OSError:
                target_str = "127.0.0.1"

        ip_obj = validate_ip(target_str)
        classification = "public"
        if ip_obj.is_loopback:
            classification = "loopback"
        elif ip_obj.is_private:
            classification = "private (RFC1918/RFC4193)"
        elif ip_obj.is_multicast:
            classification = "multicast"
        elif ip_obj.is_link_local:
            classification = "link-local"
        elif ip_obj.is_reserved:
            classification = "reserved"

        try:
            rdns = socket.gethostbyaddr(str(ip_obj))[0]
        except OSError:
            rdns = "Not resolved"

        geo_data: dict[str, Any] = {}
        public_ip_data: dict[str, Any] = {}

        if (
            include_geo
            and ip_obj.is_global
            and not self.config.offline_mode
            and bool(self.config.get("enable_online_ip_enrichment", True))
        ):
            geo_data = fetch_ip_geolocation(
                str(ip_obj),
                offline_mode=self.config.offline_mode,
                timeout=float(self.config.get("http_timeout_seconds", 6.0)),
            )
            if geo_data.get("available"):
                online_sources.append(geo_data["source"])
                self.db.update_integration_status("ip_geolocation", "ok")
            elif geo_data.get("error"):
                warnings.append(f"Geolocation unavailable: {geo_data['error']}")
                self.db.update_integration_status("ip_geolocation", "unreachable")
        elif ip_obj.is_global and self.config.offline_mode:
            warnings.append("Offline mode enabled: external geolocation lookup skipped.")

        if not ip.strip() and not self.config.offline_mode:
            public_ip_data = fetch_public_ip(offline_mode=self.config.offline_mode)
            if public_ip_data.get("available"):
                online_sources.append(public_ip_data["source"])

        findings = [
            Finding(
                title=f"IP {ip_obj} classified as {classification}",
                severity=Severity.INFO,
                description=f"IPv{ip_obj.version} address; reverse DNS: {rdns}.",
                evidence=str(ip_obj),
                source="local validation",
            )
        ]
        if geo_data.get("available"):
            findings.append(
                Finding(
                    title="External geolocation & ASN metadata retrieved",
                    severity=Severity.INFO,
                    description=(
                        f"{geo_data.get('city')}, {geo_data.get('region')}, {geo_data.get('country')} "
                        f"| ISP: {geo_data.get('isp')} | ASN: {geo_data.get('asn')} "
                        "(approximate/externally sourced)."
                    ),
                    evidence=str(ip_obj),
                    source=geo_data["source"],
                )
            )

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=str(ip_obj),
            summary=f"{ip_obj} (IPv{ip_obj.version}, {classification}), rDNS: {rdns}",
            data={
                "ip": str(ip_obj),
                "version": ip_obj.version,
                "classification": classification,
                "is_global": ip_obj.is_global,
                "is_private": ip_obj.is_private,
                "reverse_dns": rdns,
                "geolocation": geo_data,
                "public_ip_info": public_ip_data,
            },
            findings=findings,
            warnings=warnings,
            online_sources_used=online_sources,
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="ip", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        ip_val = Prompt.ask("Enter IP address (leave blank for local host IP)", default="")
        geo = False
        if not self.config.offline_mode:
            geo = Confirm.ask("Query external geolocation for public IPs?", default=True)
        res = self.run(ip=ip_val, include_geo=geo)
        table = Table(title=f"IP Lookup — {res.target}", border_style="green")
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="white")
        table.add_row("IP Address", res.data["ip"])
        table.add_row("Version", f"IPv{res.data['version']}")
        table.add_row("Classification", res.data["classification"])
        table.add_row("Reverse DNS", res.data["reverse_dns"])
        geo_d = res.data.get("geolocation") or {}
        if geo_d.get("available"):
            table.add_row(
                "Location (External)",
                f"{geo_d.get('city')}, {geo_d.get('region')}, {geo_d.get('country')}",
            )
            table.add_row("ISP / ASN", f"{geo_d.get('isp')} (AS{geo_d.get('asn')})")
            table.add_row("Data Provenance", geo_d.get("source", "External"))
        console.print(table)
        return res
