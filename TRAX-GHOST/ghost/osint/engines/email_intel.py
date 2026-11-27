"""Email Security Intelligence Adapters: Have I Been Pwned, Holehe, Epieos, GHunt."""

from __future__ import annotations

import re
import sys
import time
from typing import Any
from urllib.parse import quote

import dns.exception
import dns.resolver

from ghost.core.validators import ValidationError
from ghost.osint.engines.base import BaseOSINTEngine
from ghost.osint.models import (
    ConfidenceLevel,
    EngineExecutionResult,
    EngineStatus,
    NormalizedFinding,
    VerificationStatus,
)


EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}$")


def validate_email_address(email_addr: str) -> tuple[str, str]:
    cleaned = email_addr.strip().lower()
    if not EMAIL_REGEX.match(cleaned):
        raise ValidationError(f"Invalid email address format: {email_addr!r}")
    _, domain = cleaned.split("@", 1)
    return cleaned, domain


class HIBPEngine(BaseOSINTEngine):
    engine_id = "hibp"
    name = "Have I Been Pwned"
    category = "email"
    license_name = "Commercial API / HIBP Terms"
    official_repo = "https://haveibeenpwned.com/API/v3"
    install_instructions = "Configure HIBP_API_KEY in API Configuration (requires paid HIBP v3 API subscription)."
    requires_api_key = True
    api_key_providers = ("hibp",)
    api_key_env_vars = ("HIBP_API_KEY",)

    @staticmethod
    def analyze_domain_security(domain: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3.0
        resolver.lifetime = 3.0
        mx_hosts: list[str] = []
        has_spf = False
        has_dmarc = False
        try:
            mx_ans = resolver.resolve(domain, "MX")
            mx_hosts = [r.to_text() for r in mx_ans]
        except Exception:
            pass
        try:
            txt_ans = resolver.resolve(domain, "TXT")
            has_spf = any("v=spf1" in r.to_text().lower() for r in txt_ans)
        except Exception:
            pass
        try:
            dm_ans = resolver.resolve(f"_dmarc.{domain}", "TXT")
            has_dmarc = any("v=dmarc1" in r.to_text().lower() for r in dm_ans)
        except Exception:
            pass

        findings.append(
            NormalizedFinding(
                investigation_id=None,
                engine_name="Have I Been Pwned",
                finding_category="email",
                finding_title=f"Email domain posture for {domain}",
                verification_status=VerificationStatus.VERIFIED,
                confidence_level=ConfidenceLevel.HIGH,
                confidence_score=0.9,
                evidence_reference=f"dns-email:{domain}",
                summary=f"MX={len(mx_hosts)}, SPF={'present' if has_spf else 'missing'}, DMARC={'present' if has_dmarc else 'missing'}",
                metadata={"mx": mx_hosts, "has_spf": has_spf, "has_dmarc": has_dmarc},
            )
        )
        return findings

    def execute(self, target: str, *, timeout: float = 12.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        email_addr, domain = validate_email_address(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(email_addr, av, t0)

        api_key = self.repo.resolve_api_key("hibp")
        findings: list[NormalizedFinding] = []
        try:
            resp = self.http_request(
                "GET",
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email_addr)}",
                headers={"hibp-api-key": api_key},
                params={"truncateResponse": "false"},
                timeout=timeout,
            )
            if resp.status_code == 404:
                findings.append(
                    NormalizedFinding(
                        investigation_id=None,
                        engine_name=self.name,
                        finding_category="email",
                        finding_title=f"No breaches reported by HIBP for {email_addr}",
                        public_source_url="https://haveibeenpwned.com/",
                        verification_status=VerificationStatus.NO_RESULT,
                        confidence_level=ConfidenceLevel.HIGH,
                        confidence_score=0.9,
                        evidence_reference=f"hibp:{email_addr}",
                        summary="HTTP 404 from HIBP indicates no indexed breaches for this address.",
                    )
                )
            elif resp.status_code == 429:
                return EngineExecutionResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    category=self.category,
                    target=email_addr,
                    status="rate_limited",
                    warnings=["HIBP rate limit exceeded (HTTP 429)."],
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                )
            else:
                resp.raise_for_status()
                breaches = resp.json()
                for b in breaches:
                    findings.append(
                        NormalizedFinding(
                            investigation_id=None,
                            engine_name=self.name,
                            finding_category="email",
                            finding_title=f"Breach exposure: {b.get('Name', 'Unknown')} ({b.get('BreachDate', '')})",
                            public_source_url="https://haveibeenpwned.com/",
                            verification_status=VerificationStatus.VERIFIED,
                            confidence_level=ConfidenceLevel.HIGH,
                            confidence_score=0.95,
                            evidence_reference=f"hibp:{b.get('Name')}",
                            summary=f"Data classes: {', '.join(b.get('DataClasses', [])[:8])}",
                            metadata={"domain": b.get("Domain"), "breach_date": b.get("BreachDate")},
                        )
                    )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=email_addr,
                status="completed",
                findings=findings,
                raw_count=len(findings),
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=email_addr,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class HoleheEngine(BaseOSINTEngine):
    engine_id = "holehe"
    name = "Holehe"
    category = "email"
    license_name = "GPL-3.0"
    official_repo = "https://github.com/megadose/holehe"
    install_instructions = "pip install holehe"
    binary_names = ("holehe",)
    python_packages = ("holehe",)

    def execute(self, target: str, *, timeout: float = 45.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        email_addr, _ = validate_email_address(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(email_addr, av, t0)
        binary = self._find_binary()
        cmd = (
            [binary, email_addr, "--only-used", "--no-color"]
            if binary
            else [sys.executable, "-m", "holehe", email_addr, "--only-used", "--no-color"]
        )
        try:
            rc, stdout, stderr = self.run_subprocess(cmd, timeout=timeout)
            findings: list[NormalizedFinding] = []
            for line in stdout.splitlines():
                clean = line.strip()
                if clean.startswith("[+]"):
                    site = clean[3:].strip()
                    findings.append(
                        NormalizedFinding(
                            investigation_id=None,
                            engine_name=self.name,
                            finding_category="email",
                            finding_title=f"Authorized registration check hit: {site}",
                            verification_status=VerificationStatus.POSSIBLE_MATCH,
                            confidence_level=ConfidenceLevel.MEDIUM,
                            confidence_score=0.65,
                            evidence_reference=f"holehe:{site}",
                            error_or_limitation="Authorized audit use only; never attempt login/credential collection.",
                            summary=clean,
                        )
                    )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=email_addr,
                status="completed" if rc == 0 else "error",
                findings=findings,
                errors=[stderr.strip()] if rc != 0 and stderr.strip() else [],
                raw_count=len(findings),
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=email_addr,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class EpieosEngine(BaseOSINTEngine):
    engine_id = "epieos"
    name = "Epieos"
    category = "email"
    license_name = "Commercial API"
    official_repo = "https://epieos.com/"
    install_instructions = "Configure EPIEOS_API_KEY in API Configuration (official Epieos API)."
    requires_api_key = True
    api_key_providers = ("epieos",)
    api_key_env_vars = ("EPIEOS_API_KEY",)

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        email_addr, _ = validate_email_address(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(email_addr, av, t0)
        api_key = self.repo.resolve_api_key("epieos")
        try:
            resp = self.http_request(
                "GET",
                "https://api.epieos.com/v1/email",
                headers={"Authorization": f"Bearer {api_key}"},
                params={"email": email_addr},
                timeout=timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            findings = [
                NormalizedFinding(
                    investigation_id=None,
                    engine_name=self.name,
                    finding_category="email",
                    finding_title=f"Epieos email lookup for {email_addr}",
                    public_source_url="https://epieos.com/",
                    verification_status=VerificationStatus.UNVERIFIED,
                    confidence_level=ConfidenceLevel.MEDIUM,
                    confidence_score=0.7,
                    evidence_reference=f"epieos:{email_addr}",
                    summary="Public account indicator data returned by Epieos API.",
                    metadata=data if isinstance(data, dict) else {"raw": str(data)},
                )
            ]
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=email_addr,
                status="completed",
                findings=findings,
                raw_count=len(findings),
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=email_addr,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class GHuntEngine(BaseOSINTEngine):
    engine_id = "ghunt"
    name = "GHunt"
    category = "email"
    license_name = "AGPL-3.0"
    official_repo = "https://github.com/mxrch/GHunt"
    install_instructions = "pip install ghunt (requires user-authorized ghunt login session)"
    binary_names = ("ghunt",)
    python_packages = ("ghunt",)

    def execute(self, target: str, *, timeout: float = 45.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        email_addr, _ = validate_email_address(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(email_addr, av, t0)
        binary = self._find_binary()
        cmd = [binary, "email", email_addr] if binary else [sys.executable, "-m", "ghunt", "email", email_addr]
        try:
            rc, stdout, stderr = self.run_subprocess(cmd, timeout=timeout)
            findings = [
                NormalizedFinding(
                    investigation_id=None,
                    engine_name=self.name,
                    finding_category="email",
                    finding_title=f"GHunt authorized public profile query: {email_addr}",
                    verification_status=VerificationStatus.UNVERIFIED,
                    confidence_level=ConfidenceLevel.MEDIUM,
                    confidence_score=0.6,
                    evidence_reference=f"ghunt:{email_addr}",
                    summary=stdout.strip()[:400] or "GHunt execution completed.",
                )
            ] if rc == 0 else []
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=email_addr,
                status="completed" if rc == 0 else "error",
                findings=findings,
                errors=[stderr.strip()] if rc != 0 and stderr.strip() else [],
                raw_count=len(findings),
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=email_addr,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
