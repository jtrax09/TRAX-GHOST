"""Module 7: Website Security — availability, HTTP status, redirects, TLS & headers."""

from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import validate_url
from ghost.integrations.http_client import OfflineModeError, safe_request
from ghost.modules.base import BaseModule


SECURITY_HEADERS = {
    "Strict-Transport-Security": ("HIGH", "Enforces HTTPS and prevents protocol downgrade."),
    "Content-Security-Policy": ("MEDIUM", "Mitigates XSS and unauthorized script injection."),
    "X-Frame-Options": ("MEDIUM", "Protects against clickjacking framing attacks."),
    "X-Content-Type-Options": ("LOW", "Prevents MIME-type sniffing."),
    "Referrer-Policy": ("LOW", "Controls leakage of referrer metadata."),
    "Permissions-Policy": ("INFO", "Restricts browser APIs (camera, geolocation, etc.)."),
}


class WebsiteSecurityModule(BaseModule):
    module_id = "website"
    menu_number = 7
    name = "WEBSITE SECURITY"
    description = "Website availability, HTTP redirects, SSL/TLS inspection & header audit"

    def _inspect_tls(self, hostname: str, port: int, timeout: float) -> dict[str, Any]:
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    proto = ssock.version()
                    cipher = ssock.cipher()
                    subject = dict(x[0] for x in cert.get("subject", ()))
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    not_after = cert.get("notAfter", "")
                    days_remaining = None
                    if not_after:
                        try:
                            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            days_remaining = (exp_dt - datetime.now(timezone.utc)).days
                        except ValueError:
                            pass
                    return {
                        "tls_available": True,
                        "verified": True,
                        "protocol": proto,
                        "cipher": cipher[0] if cipher else "",
                        "subject_cn": subject.get("commonName", ""),
                        "issuer_org": issuer.get("organizationName", issuer.get("commonName", "")),
                        "not_after": not_after,
                        "days_remaining": days_remaining,
                        "san_count": len(cert.get("subjectAltName", ())),
                    }
        except ssl.SSLCertVerificationError as exc:
            return {"tls_available": True, "verified": False, "error": str(exc)}
        except (OSError, ssl.SSLError) as exc:
            return {"tls_available": False, "verified": False, "error": str(exc)}

    def run(self, url: str, save: bool = True, **kwargs: Any) -> ModuleResult:
        t0 = time.perf_counter()
        target_url = validate_url(url)
        parsed = urlparse(target_url)
        hostname = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        timeout = float(self.config.get("http_timeout_seconds", 8.0))

        findings: list[Finding] = []
        recommendations: list[str] = []
        errors: list[str] = []
        redirects: list[dict[str, Any]] = []
        headers_present: dict[str, str] = {}
        headers_missing: list[str] = []
        tls_info: dict[str, Any] = {}
        status_code: int | None = None
        final_url = target_url

        if self.config.offline_mode and hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise OfflineModeError(
                "Offline mode is enabled; external website checks are disabled except localhost."
            )

        if parsed.scheme == "https":
            tls_info = self._inspect_tls(hostname, port, timeout)
            if not tls_info.get("verified"):
                findings.append(
                    Finding(
                        title="SSL/TLS certificate verification failed or unavailable",
                        severity=Severity.HIGH,
                        description=str(tls_info.get("error", "TLS handshake/verification failed.")),
                        recommendation="Install a valid trusted CA certificate and enable TLS 1.2/1.3.",
                    )
                )
            elif tls_info.get("days_remaining") is not None and tls_info["days_remaining"] < 21:
                findings.append(
                    Finding(
                        title="TLS certificate expiring soon",
                        severity=Severity.MEDIUM,
                        description=f"Certificate expires in {tls_info['days_remaining']} day(s).",
                        recommendation="Renew TLS certificate promptly.",
                    )
                )
        else:
            findings.append(
                Finding(
                    title="Target uses unencrypted HTTP scheme",
                    severity=Severity.MEDIUM,
                    description="Traffic over plain HTTP can be intercepted or modified in transit.",
                    recommendation="Redirect all HTTP traffic to HTTPS with HSTS enabled.",
                )
            )

        try:
            resp = safe_request("GET", target_url, offline_mode=False, timeout=timeout, allow_redirects=True)
            status_code = resp.status_code
            final_url = resp.url
            for hist in resp.history:
                redirects.append(
                    {
                        "status_code": hist.status_code,
                        "from": hist.url,
                        "to": hist.headers.get("Location", ""),
                    }
                )
            resp_headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            for hdr, (sev_str, rec) in SECURITY_HEADERS.items():
                val = resp_headers_lower.get(hdr.lower())
                if val:
                    headers_present[hdr] = val
                else:
                    headers_missing.append(hdr)
                    if hdr == "Strict-Transport-Security" and parsed.scheme != "https":
                        continue
                    findings.append(
                        Finding(
                            title=f"Missing security header: {hdr}",
                            severity=Severity[sev_str],
                            description=f"Response from {final_url} did not include {hdr}.",
                            recommendation=rec,
                        )
                    )
                    recommendations.append(f"Add {hdr}: {rec}")
            if "server" in resp_headers_lower:
                findings.append(
                    Finding(
                        title="Server banner header exposed",
                        severity=Severity.INFO,
                        description=f"Server header advertises: {resp_headers_lower['server']}",
                        recommendation="Minimize detailed version banners in Server headers.",
                    )
                )
        except requests.RequestException as exc:
            errors.append(f"HTTP request failed: {exc}")
            findings.append(
                Finding(
                    title="Website unreachable or connection failed",
                    severity=Severity.MEDIUM,
                    description=str(exc),
                )
            )

        duration = round((time.perf_counter() - t0) * 1000, 2)
        summary = (
            f"HTTP {status_code} ({final_url}) | {len(headers_present)}/{len(SECURITY_HEADERS)} security headers"
            if status_code is not None
            else f"Website check failed for {target_url}"
        )
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=target_url,
            status="completed" if not errors else "completed_with_errors",
            summary=summary,
            data={
                "url": target_url,
                "final_url": final_url,
                "status_code": status_code,
                "redirects": redirects,
                "tls": tls_info,
                "security_headers_present": headers_present,
                "security_headers_missing": headers_missing,
            },
            findings=findings,
            recommendations=recommendations,
            errors=errors,
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="url", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        url = Prompt.ask("Enter authorized website URL (e.g., https://example.com)")
        res = self.run(url=url)
        table = Table(title=f"Website Security — {res.target}", border_style="green")
        table.add_column("Check", style="cyan")
        table.add_column("Result", style="white")
        table.add_row("HTTP Status", str(res.data["status_code"]))
        table.add_row("Final URL", str(res.data["final_url"]))
        table.add_row("Redirects", str(len(res.data["redirects"])))
        tls = res.data.get("tls") or {}
        if tls:
            table.add_row("TLS Protocol", str(tls.get("protocol", tls.get("error", "N/A"))))
            table.add_row("Cert Days Left", str(tls.get("days_remaining", "N/A")))
        table.add_row(
            "Headers Present",
            ", ".join(res.data["security_headers_present"].keys()) or "None",
        )
        table.add_row(
            "Headers Missing",
            ", ".join(res.data["security_headers_missing"]) or "None",
        )
        console.print(table)
        return res
