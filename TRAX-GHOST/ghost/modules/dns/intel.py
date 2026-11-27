"""Module 6: DNS Intelligence — full record lookup, diagnostics & export."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import dns.exception
import dns.resolver
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import validate_domain
from ghost.modules.base import BaseModule


RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")


class DNSIntelligenceModule(BaseModule):
    module_id = "dns"
    menu_number = 6
    name = "DNS INTELLIGENCE"
    description = "DNS A, AAAA, MX, NS, TXT, CNAME, SOA records, diagnostics & export"

    def _query_record(self, resolver: dns.resolver.Resolver, domain: str, rtype: str) -> list[str]:
        try:
            answers = resolver.resolve(domain, rtype)
            return [rdata.to_text() for rdata in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            return []
        except dns.exception.DNSException as exc:
            return [f"error:{exc}"]

    def run(
        self,
        domain: str,
        record_types: list[str] | None = None,
        nameserver: str = "",
        export_path: str = "",
        save: bool = True,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        clean_domain = validate_domain(domain)
        types = [t.upper() for t in (record_types or list(RECORD_TYPES))]
        resolver = dns.resolver.Resolver()
        timeout = float(self.config.get("dns_timeout_seconds", 4.0))
        resolver.timeout = timeout
        resolver.lifetime = timeout
        if nameserver:
            resolver.nameservers = [nameserver]

        records: dict[str, list[str]] = {}
        diagnostics: list[str] = []
        findings: list[Finding] = []
        recommendations: list[str] = []

        for rtype in types:
            vals = self._query_record(resolver, clean_domain, rtype)
            records[rtype] = vals

        # Defensive DNS diagnostics (SPF / DMARC checks)
        txt_records = records.get("TXT", [])
        has_spf = any("v=spf1" in t.lower() for t in txt_records)
        if not has_spf:
            findings.append(
                Finding(
                    title="SPF record not detected in domain TXT records",
                    severity=Severity.LOW,
                    description="No v=spf1 TXT record was returned for the domain.",
                    recommendation="Publish an SPF TXT policy if this domain sends email.",
                )
            )
            recommendations.append("Configure an explicit SPF TXT record to restrict authorized mail senders.")

        dmarc_vals = self._query_record(resolver, f"_dmarc.{clean_domain}", "TXT")
        records["DMARC"] = dmarc_vals
        if not any("v=dmarc1" in d.lower() for d in dmarc_vals):
            findings.append(
                Finding(
                    title="DMARC policy not detected at _dmarc subdomain",
                    severity=Severity.LOW,
                    description="No v=DMARC1 record found.",
                    recommendation="Publish a DMARC record with monitoring/quarantine/reject policy.",
                )
            )

        ns_vals = records.get("NS", [])
        if len(ns_vals) == 1:
            diagnostics.append("Single nameserver detected; redundancy recommended.")
        elif len(ns_vals) >= 2:
            diagnostics.append(f"Redundant nameservers configured ({len(ns_vals)}).")

        total_records = sum(len(v) for v in records.values() if not any(x.startswith("error:") for x in v))
        if not findings:
            findings.append(
                Finding(
                    title=f"Retrieved {total_records} DNS record(s) for {clean_domain}",
                    severity=Severity.INFO,
                    description="SPF and DMARC indicators present.",
                )
            )

        exported_to = ""
        if export_path:
            out = Path(export_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps({"domain": clean_domain, "records": records, "diagnostics": diagnostics}, indent=2), encoding="utf-8")
            exported_to = str(out)

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=clean_domain,
            summary=f"Resolved {total_records} DNS record(s) across {len(records)} types for {clean_domain}",
            data={
                "domain": clean_domain,
                "records": records,
                "diagnostics": diagnostics,
                "exported_to": exported_to,
            },
            findings=findings,
            recommendations=recommendations,
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="domain", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        domain = Prompt.ask("Enter domain to inspect (e.g., example.com)")
        export_file = Prompt.ask("Optional JSON export path (leave blank to skip)", default="")
        res = self.run(domain=domain, export_path=export_file)
        table = Table(title=f"DNS Records — {res.target}", border_style="green")
        table.add_column("Type", style="cyan")
        table.add_column("Values", style="white")
        for rtype, vals in res.data["records"].items():
            table.add_row(rtype, "\n".join(vals) if vals else "[dim]None[/dim]")
        console.print(table)
        return res
