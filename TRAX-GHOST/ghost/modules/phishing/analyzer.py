"""Module 8: Phishing Intelligence — defensive URL, homograph & email header analysis."""

from __future__ import annotations

import email
import email.policy
import re
import time
from typing import Any
from urllib.parse import urlparse

import requests
from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import ValidationError, validate_url
from ghost.integrations.http_client import safe_request
from ghost.integrations.url_reputation import check_url_reputation
from ghost.modules.base import BaseModule


SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".work", ".zip", ".mov"
}
IMPERSONATION_BRANDS = (
    "paypal", "microsoft", "apple", "google", "amazon", "netflix",
    "bankofamerica", "chase", "wellsfargo", "dhl", "fedex", "linkedin", "github",
)
PHISH_KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "wallet", "confirm", "suspend")


class PhishingIntelligenceModule(BaseModule):
    module_id = "phishing"
    menu_number = 8
    name = "PHISHING INTELLIGENCE"
    description = "Defensive URL risk scoring, homograph detection & email header analysis"

    @staticmethod
    def _has_non_ascii_or_punycode(host: str) -> tuple[bool, list[str]]:
        reasons: list[str] = []
        if "xn--" in host.lower():
            reasons.append("Punycode (IDN) label 'xn--' present in hostname")
        if any(ord(ch) > 127 for ch in host):
            reasons.append("Non-ASCII Unicode characters present in hostname (homograph risk)")
        # Mixed script heuristic: Latin + Cyrillic lookalikes
        has_latin = any("a" <= ch.lower() <= "z" for ch in host)
        has_cyrillic = any(0x0400 <= ord(ch) <= 0x04FF for ch in host)
        if has_latin and has_cyrillic:
            reasons.append("Mixed Latin/Cyrillic characters detected")
        return bool(reasons), reasons

    def analyze_url(
        self,
        url: str,
        check_redirects: bool = False,
        check_reputation: bool = True,
    ) -> dict[str, Any]:
        clean_url = validate_url(url)
        parsed = urlparse(clean_url)
        host = (parsed.hostname or "").lower()
        score = 0
        indicators: list[dict[str, str]] = []
        online_sources: list[str] = []

        if parsed.scheme == "http":
            score += 15
            indicators.append({"type": "insecure_scheme", "detail": "Uses unencrypted HTTP instead of HTTPS"})

        if parsed.username or "@" in parsed.netloc:
            score += 35
            indicators.append({"type": "userinfo_obfuscation", "detail": "URL contains '@' userinfo segment"})

        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            score += 30
            indicators.append({"type": "raw_ip_host", "detail": f"Uses raw IPv4 host {host} instead of domain"})

        homograph, h_reasons = self._has_non_ascii_or_punycode(host)
        if homograph:
            score += 35
            for r in h_reasons:
                indicators.append({"type": "homograph_indicator", "detail": r})

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            score += 15
            indicators.append({"type": "high_risk_tld", "detail": f"Hostname uses frequently abused TLD: {host}"})

        if host.count(".") >= 4:
            score += 15
            indicators.append({"type": "excessive_subdomains", "detail": f"Deep subdomain nesting ({host.count('.')} dots)"})

        # Brand impersonation check (brand appears in subdomain/path but not registrable root)
        labels = host.split(".")
        reg_domain = ".".join(labels[-2:]) if len(labels) >= 2 else host
        full_lower = clean_url.lower()
        for brand in IMPERSONATION_BRANDS:
            if brand in full_lower and brand not in reg_domain:
                score += 25
                indicators.append(
                    {
                        "type": "brand_impersonation",
                        "detail": f"Brand keyword '{brand}' appears outside registrable domain '{reg_domain}'",
                    }
                )
                break

        kw_hits = [kw for kw in PHISH_KEYWORDS if kw in parsed.path.lower() or kw in host]
        if len(kw_hits) >= 2:
            score += 15
            indicators.append(
                {
                    "type": "credential_lure_keywords",
                    "detail": f"Multiple lure keywords in URL: {', '.join(kw_hits)}",
                }
            )

        redirects: list[str] = []
        if check_redirects and not self.config.offline_mode:
            try:
                resp = safe_request(
                    "HEAD",
                    clean_url,
                    offline_mode=False,
                    timeout=float(self.config.get("http_timeout_seconds", 6.0)),
                    allow_redirects=True,
                )
                redirects = [h.url for h in resp.history] + [resp.url]
                if len(resp.history) >= 2:
                    score += 15
                    indicators.append(
                        {
                            "type": "multi_hop_redirect",
                            "detail": f"URL redirects through {len(resp.history)} hop(s)",
                        }
                    )
            except requests.RequestException:
                pass

        reputation: dict[str, Any] = {}
        if (
            check_reputation
            and not self.config.offline_mode
            and bool(self.config.get("enable_online_url_reputation", True))
            and host not in {"127.0.0.1", "localhost"}
        ):
            reputation = check_url_reputation(
                clean_url,
                offline_mode=self.config.offline_mode,
                timeout=float(self.config.get("http_timeout_seconds", 6.0)),
            )
            if reputation.get("available"):
                online_sources.append(reputation["source"])
                self.db.update_integration_status("url_reputation", "ok")
                if reputation.get("query_status") == "ok":
                    score += 50
                    indicators.append(
                        {
                            "type": "external_reputation_hit",
                            "detail": f"Listed in URLhaus ({reputation.get('threat', 'malware/phishing')})",
                        }
                    )

        score = min(score, 100)
        risk_level = "HIGH" if score >= 55 else "MEDIUM" if score >= 25 else "LOW"
        return {
            "mode": "url",
            "url": clean_url,
            "host": host,
            "risk_score": score,
            "risk_level": risk_level,
            "indicators": indicators,
            "redirects": redirects,
            "reputation": reputation,
            "online_sources": online_sources,
        }

    @staticmethod
    def analyze_email_headers(raw_headers: str) -> dict[str, Any]:
        if not raw_headers.strip():
            raise ValidationError("Email headers cannot be empty.")
        msg = email.parser.Parser(policy=email.policy.default).parsestr(raw_headers)
        from_hdr = str(msg.get("From", ""))
        return_path = str(msg.get("Return-Path", ""))
        reply_to = str(msg.get("Reply-To", ""))
        auth_results = str(msg.get("Authentication-Results", ""))
        received = [str(v) for v in msg.get_all("Received", [])]

        indicators: list[dict[str, str]] = []
        score = 0

        from_domain = from_hdr.split("@")[-1].strip("> ").lower() if "@" in from_hdr else ""
        rp_domain = return_path.split("@")[-1].strip("> ").lower() if "@" in return_path else ""
        rt_domain = reply_to.split("@")[-1].strip("> ").lower() if "@" in reply_to else ""

        if from_domain and rp_domain and from_domain != rp_domain:
            score += 25
            indicators.append(
                {
                    "type": "from_return_path_mismatch",
                    "detail": f"From domain ({from_domain}) differs from Return-Path ({rp_domain})",
                }
            )
        if from_domain and rt_domain and from_domain != rt_domain:
            score += 20
            indicators.append(
                {
                    "type": "reply_to_mismatch",
                    "detail": f"From domain ({from_domain}) differs from Reply-To ({rt_domain})",
                }
            )

        auth_lower = auth_results.lower()
        for mech in ("spf=fail", "spf=softfail", "dkim=fail", "dmarc=fail"):
            if mech in auth_lower:
                score += 25
                indicators.append({"type": "auth_failure", "detail": f"Header reports {mech}"})

        score = min(score, 100)
        risk_level = "HIGH" if score >= 50 else "MEDIUM" if score >= 20 else "LOW"
        return {
            "mode": "email_headers",
            "from": from_hdr,
            "return_path": return_path,
            "reply_to": reply_to,
            "authentication_results": auth_results,
            "received_hops": len(received),
            "risk_score": score,
            "risk_level": risk_level,
            "indicators": indicators,
        }

    def run(
        self,
        url: str = "",
        email_headers: str = "",
        check_redirects: bool = False,
        check_reputation: bool = True,
        save: bool = True,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        if not url and not email_headers:
            raise ValidationError("Provide either a URL or raw email headers for defensive analysis.")

        if email_headers:
            analysis = self.analyze_email_headers(email_headers)
            target_label = analysis.get("from") or "email-headers"
            online_sources: list[str] = []
        else:
            analysis = self.analyze_url(
                url, check_redirects=check_redirects, check_reputation=check_reputation
            )
            target_label = analysis["url"]
            online_sources = analysis.get("online_sources", [])

        sev_map = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.INFO}
        findings: list[Finding] = []
        for ind in analysis["indicators"]:
            findings.append(
                Finding(
                    title=f"Phishing indicator: {ind['type']}",
                    severity=sev_map.get(analysis["risk_level"], Severity.MEDIUM),
                    description=ind["detail"],
                    evidence=target_label,
                    source="external" if "external" in ind["type"] else "local heuristic",
                )
            )
        if not findings:
            findings.append(
                Finding(
                    title="No obvious phishing indicators detected",
                    severity=Severity.INFO,
                    description=f"Risk score {analysis['risk_score']}/100 ({analysis['risk_level']}).",
                )
            )

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=target_label,
            summary=f"Phishing Risk: {analysis['risk_level']} ({analysis['risk_score']}/100), {len(analysis['indicators'])} indicator(s)",
            data=analysis,
            findings=findings,
            recommendations=[
                "Verify sender authenticity out-of-band before clicking links or entering credentials.",
                "Block confirmed malicious domains at DNS/email gateway controls.",
            ],
            online_sources_used=online_sources,
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="phishing", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        mode = Prompt.ask("Analyze URL or Email Headers?", choices=["url", "email"], default="url")
        if mode == "url":
            url = Prompt.ask("Enter suspicious URL to inspect")
            redir = False
            if not self.config.offline_mode:
                redir = Confirm.ask("Follow HTTP redirects (HEAD request)?", default=False)
            res = self.run(url=url, check_redirects=redir)
        else:
            console.print("[cyan]Paste email headers (end with an empty line):[/cyan]")
            lines: list[str] = []
            while True:
                line = input()
                if not line:
                    break
                lines.append(line)
            res = self.run(email_headers="\n".join(lines))

        table = Table(title="Phishing Intelligence Assessment", border_style="green")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")
        table.add_row("Risk Level", res.data["risk_level"])
        table.add_row("Risk Score", f"{res.data['risk_score']}/100")
        for ind in res.data["indicators"]:
            table.add_row(ind["type"], ind["detail"])
        console.print(table)
        return res
