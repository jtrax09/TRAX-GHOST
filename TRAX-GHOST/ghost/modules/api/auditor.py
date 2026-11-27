"""Module 13: API Security — HTTP config, headers, auth, error leakage & TLS checks."""

from __future__ import annotations

import re
import time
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


ERROR_LEAK_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
    re.compile(r"SQLSTATE\[|syntax error at or near|mysql_fetch", re.IGNORECASE),
    re.compile(r"Exception in thread|NullPointerException|at java\.", re.IGNORECASE),
    re.compile(r"Fatal error:.*on line \d+", re.IGNORECASE),
]


class APISecurityModule(BaseModule):
    module_id = "api"
    menu_number = 13
    name = "API SECURITY"
    description = "Authorized API security headers, CORS, TLS, auth & error exposure checks"

    def run(
        self,
        url: str,
        method: str = "GET",
        save: bool = True,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        target_url = validate_url(url)
        parsed = urlparse(target_url)
        hostname = parsed.hostname or ""
        timeout = float(self.config.get("http_timeout_seconds", 8.0))

        if self.config.offline_mode and hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise OfflineModeError(
                "Offline mode is enabled; external API checks are skipped except localhost."
            )

        findings: list[Finding] = []
        recommendations: list[str] = []
        errors: list[str] = []
        status_code: int | None = None
        headers_out: dict[str, str] = {}
        content_type = ""

        if parsed.scheme != "https":
            findings.append(
                Finding(
                    title="API endpoint accessed over unencrypted HTTP",
                    severity=Severity.HIGH,
                    description="API tokens and payloads transmitted over HTTP lack transport confidentiality.",
                    recommendation="Enforce HTTPS (TLS 1.2+) and disable plaintext HTTP.",
                )
            )

        try:
            resp = safe_request(method.upper(), target_url, offline_mode=False, timeout=timeout)
            status_code = resp.status_code
            headers_out = dict(resp.headers)
            lower = {k.lower(): v for k, v in resp.headers.items()}
            content_type = lower.get("content-type", "")

            if lower.get("access-control-allow-origin") == "*":
                findings.append(
                    Finding(
                        title="Permissive CORS wildcard (Access-Control-Allow-Origin: *)",
                        severity=Severity.MEDIUM,
                        description="Wildcard CORS allows any third-party origin to read API responses.",
                        evidence="Access-Control-Allow-Origin: *",
                        recommendation="Restrict CORS to explicitly trusted origin domains.",
                    )
                )

            if "x-content-type-options" not in lower:
                findings.append(
                    Finding(
                        title="Missing X-Content-Type-Options header",
                        severity=Severity.LOW,
                        description="API response lacks 'nosniff' directive.",
                        recommendation="Set X-Content-Type-Options: nosniff.",
                    )
                )

            if "cache-control" not in lower:
                findings.append(
                    Finding(
                        title="Missing Cache-Control directive on API response",
                        severity=Severity.LOW,
                        description="Sensitive API payloads may be cached by intermediaries if Cache-Control is absent.",
                        recommendation="Set Cache-Control: no-store for authenticated/sensitive API endpoints.",
                    )
                )

            if "x-powered-by" in lower or "server" in lower:
                banner = lower.get("x-powered-by") or lower.get("server")
                findings.append(
                    Finding(
                        title="Technology banner exposed in API headers",
                        severity=Severity.INFO,
                        description=f"Header discloses backend stack: {banner}",
                        recommendation="Strip X-Powered-By and detailed Server version banners.",
                    )
                )

            body_sample = resp.text[:4096]
            for pat in ERROR_LEAK_PATTERNS:
                if pat.search(body_sample):
                    findings.append(
                        Finding(
                            title="Verbose stack trace or database error exposed in API response",
                            severity=Severity.HIGH,
                            description="API response body matches internal error/stack-trace signature.",
                            evidence=pat.pattern,
                            recommendation="Return generic error payloads and log stack traces server-side only.",
                        )
                    )
                    break

            if status_code == 200 and "www-authenticate" not in lower:
                findings.append(
                    Finding(
                        title="Unauthenticated HTTP 200 response observed",
                        severity=Severity.INFO,
                        description="Endpoint returned 200 OK without credentials; confirm whether public access is intended.",
                    )
                )

        except requests.RequestException as exc:
            errors.append(f"API request failed: {exc}")
            findings.append(
                Finding(
                    title="API endpoint unreachable",
                    severity=Severity.MEDIUM,
                    description=str(exc),
                )
            )

        recommendations.extend(
            [
                "Validate authentication/authorization on all non-public routes.",
                "Enforce TLS 1.2+, strict CORS allowlists, and structured error responses.",
            ]
        )

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=target_url,
            status="completed" if not errors else "completed_with_errors",
            summary=f"API {method.upper()} {target_url} -> HTTP {status_code} ({len(findings)} finding(s))",
            data={
                "url": target_url,
                "method": method.upper(),
                "status_code": status_code,
                "content_type": content_type,
                "tls_enabled": parsed.scheme == "https",
                "headers": headers_out,
            },
            findings=findings,
            recommendations=recommendations,
            errors=errors,
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="api", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        url = Prompt.ask("Enter authorized API endpoint URL (e.g., https://api.example.com/health)")
        method = Prompt.ask("HTTP Method", choices=["GET", "HEAD", "OPTIONS"], default="GET")
        res = self.run(url=url, method=method)
        table = Table(title=f"API Security Audit — {res.target}", border_style="green")
        table.add_column("Severity", style="magenta")
        table.add_column("Finding", style="cyan")
        table.add_column("Details", style="white")
        for f in res.findings:
            table.add_row(f.severity.value, f.title, f.description)
        console.print(table)
        return res
