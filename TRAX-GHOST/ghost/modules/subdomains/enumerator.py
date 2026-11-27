"""Module 2: Subdomain Intelligence — authorized DNS discovery & verification."""

from __future__ import annotations

import json
import socket
import time
from pathlib import Path
from typing import Any

import dns.exception
import dns.resolver
from rich.console import Console
from rich.progress import Progress
from rich.prompt import Confirm, Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import ValidationError, validate_domain
from ghost.integrations.http_client import OfflineModeError, safe_request
from ghost.modules.base import BaseModule


DEFAULT_SUBDOMAIN_WORDLIST = [
    "www", "mail", "webmail", "smtp", "pop", "imap", "ns1", "ns2",
    "api", "dev", "staging", "test", "app", "portal", "admin", "vpn",
    "cdn", "static", "assets", "media", "blog", "docs", "status", "auth",
    "sso", "m", "mobile", "shop", "store", "git", "ci", "monitor",
]


class SubdomainIntelligenceModule(BaseModule):
    module_id = "subdomains"
    menu_number = 2
    name = "SUBDOMAIN INTELLIGENCE"
    description = "Authorized DNS-based subdomain discovery, deduplication & verification"

    def _resolve_host(self, fqdn: str, timeout: float = 3.0) -> list[str]:
        ips: list[str] = []
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        resolver.timeout = timeout
        for rtype in ("A", "AAAA"):
            try:
                ans = resolver.resolve(fqdn, rtype)
                for rdata in ans:
                    ips.append(rdata.to_text())
            except (dns.exception.DNSException, OSError):
                continue
        if not ips:
            try:
                infos = socket.getaddrinfo(fqdn, None)
                ips = sorted({item[4][0] for item in infos})
            except OSError:
                pass
        return sorted(set(ips))

    def _passive_crtsh(self, domain: str, timeout: float = 6.0) -> set[str]:
        if self.config.offline_mode:
            return set()
        found: set[str] = set()
        try:
            resp = safe_request(
                "GET",
                f"https://crt.sh/?q=%25.{domain}&output=json",
                offline_mode=False,
                timeout=timeout,
            )
            if resp.status_code == 200:
                for entry in resp.json():
                    names = str(entry.get("name_value", "")).splitlines()
                    for n in names:
                        cleaned = n.strip().lower().lstrip("*.")
                        if cleaned.endswith(f".{domain}") or cleaned == domain:
                            found.add(cleaned)
        except Exception:
            pass
        return found

    def run(
        self,
        domain: str,
        wordlist: list[str] | None = None,
        use_passive: bool = False,
        rate_limit_ms: int | None = None,
        export_path: str = "",
        save: bool = True,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        clean_domain = validate_domain(domain)
        delay_s = (
            rate_limit_ms if rate_limit_ms is not None else int(self.config.get("subdomain_rate_limit_ms", 50))
        ) / 1000.0
        dns_timeout = float(self.config.get("dns_timeout_seconds", 3.0))

        candidates: set[str] = set()
        words = wordlist or DEFAULT_SUBDOMAIN_WORDLIST
        for w in words:
            label = w.strip().lower().strip(".")
            if label:
                candidates.add(f"{label}.{clean_domain}")

        online_sources: list[str] = []
        if use_passive and not self.config.offline_mode:
            passive_hits = self._passive_crtsh(clean_domain)
            if passive_hits:
                candidates.update(passive_hits)
                online_sources.append("crt.sh (certificate transparency passive source)")

        verified: list[dict[str, Any]] = []
        seen: set[str] = set()
        for fqdn in sorted(candidates):
            if fqdn in seen:
                continue
            seen.add(fqdn)
            ips = self._resolve_host(fqdn, timeout=dns_timeout)
            if ips:
                verified.append({"subdomain": fqdn, "ips": ips})
            if delay_s > 0:
                time.sleep(delay_s)

        exported_to = ""
        if export_path:
            out = Path(export_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(verified, indent=2), encoding="utf-8")
            exported_to = str(out)

        findings = [
            Finding(
                title=f"Discovered {len(verified)} resolvable subdomain(s) for {clean_domain}",
                severity=Severity.INFO,
                description=f"Checked {len(seen)} unique candidate hostnames with rate limit {delay_s*1000:.0f}ms.",
                evidence=", ".join(v["subdomain"] for v in verified[:10]) or "None resolved",
                source=", ".join(online_sources) if online_sources else "local DNS",
            )
        ]

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=clean_domain,
            summary=f"{len(verified)} verified subdomain(s) out of {len(seen)} checked for {clean_domain}",
            data={
                "domain": clean_domain,
                "checked_count": len(seen),
                "verified_subdomains": verified,
                "exported_to": exported_to,
            },
            findings=findings,
            recommendations=[
                "Audit discovered subdomains for stale DNS records or decommissioned services.",
                "Ensure unused subdomains are removed to prevent subdomain takeover risks.",
            ],
            online_sources_used=online_sources,
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="domain", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        domain = Prompt.ask("Enter authorized domain (e.g., example.com)")
        use_passive = False
        if not self.config.offline_mode:
            use_passive = Confirm.ask("Query passive Certificate Transparency (crt.sh)?", default=False)
        export_file = Prompt.ask("Optional JSON export path (leave blank to skip)", default="")
        with Progress(transient=True, console=console) as progress:
            progress.add_task(f"[cyan]Enumerating subdomains for {domain}...", total=None)
            res = self.run(domain=domain, use_passive=use_passive, export_path=export_file)
        table = Table(title=f"Subdomains — {res.target}", border_style="green")
        table.add_column("Subdomain", style="cyan")
        table.add_column("Resolved IPs", style="white")
        for item in res.data["verified_subdomains"]:
            table.add_row(item["subdomain"], ", ".join(item["ips"]))
        console.print(table)
        return res
