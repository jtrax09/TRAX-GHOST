"""Website & URL Intelligence Adapters: VirusTotal, urlscan.io, Wayback Machine, DNSDumpster, SecurityTrails, URLhaus."""

from __future__ import annotations

import base64
import time
from typing import Any
from urllib.parse import quote, urlparse

from ghost.core.validators import validate_domain, validate_url
from ghost.osint.engines.base import BaseOSINTEngine
from ghost.osint.models import (
    ConfidenceLevel,
    EngineExecutionResult,
    EngineStatus,
    NormalizedFinding,
    VerificationStatus,
)


class VirusTotalEngine(BaseOSINTEngine):
    engine_id = "virustotal"
    name = "VirusTotal"
    category = "url"
    license_name = "VirusTotal Public/Commercial API Terms"
    official_repo = "https://developers.virustotal.com/reference/overview"
    install_instructions = "Configure VT_API_KEY in API Configuration (free/premium VirusTotal API key)."
    requires_api_key = True
    api_key_providers = ("virustotal",)
    api_key_env_vars = ("VT_API_KEY",)

    def execute(self, target: str, *, timeout: float = 12.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(target, av, t0)
        api_key = self.repo.resolve_api_key("virustotal")
        is_url = "://" in target or "/" in target
        try:
            if is_url:
                clean_url = validate_url(target)
                url_id = base64.urlsafe_b64encode(clean_url.encode("utf-8")).decode("ascii").rstrip("=")
                endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
                pub_url = f"https://www.virustotal.com/gui/url/{url_id}"
            else:
                dom = validate_domain(target)
                endpoint = f"https://www.virustotal.com/api/v3/domains/{dom}"
                pub_url = f"https://www.virustotal.com/gui/domain/{dom}"

            resp = self.http_request("GET", endpoint, headers={"x-apikey": api_key}, timeout=timeout)
            if resp.status_code == 429:
                return EngineExecutionResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    category=self.category,
                    target=target,
                    status="rate_limited",
                    warnings=["VirusTotal API quota/rate limit reached (HTTP 429)."],
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                )
            resp.raise_for_status()
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            finding = NormalizedFinding(
                investigation_id=None,
                engine_name=self.name,
                finding_category="url" if is_url else "website",
                finding_title=f"VirusTotal reputation: malicious={mal}, suspicious={susp}",
                public_source_url=pub_url,
                verification_status=VerificationStatus.VERIFIED,
                confidence_level=ConfidenceLevel.HIGH,
                confidence_score=0.95,
                evidence_reference=f"vt:{target}",
                summary=f"Stats: {stats}",
                metadata={"stats": stats, "reputation": attrs.get("reputation", 0)},
            )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=target,
                status="completed",
                findings=[finding],
                raw_count=1,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=target,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class UrlscanEngine(BaseOSINTEngine):
    engine_id = "urlscan"
    name = "urlscan.io"
    category = "website"
    license_name = "urlscan.io API Terms"
    official_repo = "https://urlscan.io/docs/api/"
    install_instructions = "Public search built-in; optional URLSCAN_API_KEY enables active URL submissions."
    builtin_online_api = True
    api_key_providers = ("urlscan",)
    api_key_env_vars = ("URLSCAN_API_KEY",)

    def execute(self, target: str, *, timeout: float = 12.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        parsed = urlparse(validate_url(target)) if "://" in target else None
        domain = parsed.hostname if parsed and parsed.hostname else validate_domain(target)
        try:
            resp = self.http_request(
                "GET",
                "https://urlscan.io/api/v1/search/",
                params={"q": f"domain:{domain}", "size": 10},
                timeout=timeout,
            )
            if resp.status_code == 429:
                return EngineExecutionResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    category=self.category,
                    target=target,
                    status="rate_limited",
                    warnings=["urlscan.io rate limit reached (HTTP 429)."],
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                )
            resp.raise_for_status()
            results = resp.json().get("results", [])
            findings: list[NormalizedFinding] = []
            for item in results[:10]:
                task = item.get("task", {})
                page = item.get("page", {})
                findings.append(
                    NormalizedFinding(
                        investigation_id=None,
                        engine_name=self.name,
                        finding_category="website",
                        finding_title=f"urlscan.io snapshot: {task.get('url', domain)}",
                        public_source_url=str(item.get("result", f"https://urlscan.io/domain/{domain}")),
                        verification_status=VerificationStatus.VERIFIED,
                        confidence_level=ConfidenceLevel.HIGH,
                        confidence_score=0.85,
                        evidence_reference=f"urlscan:{item.get('_id', '')}",
                        summary=f"IP: {page.get('ip', 'N/A')} | ASN: {page.get('asn', 'N/A')} | Status: {page.get('status', 'N/A')}",
                    )
                )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=target,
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
                target=target,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class WaybackMachineEngine(BaseOSINTEngine):
    engine_id = "wayback"
    name = "Wayback Machine"
    category = "website"
    license_name = "Internet Archive Terms of Use"
    official_repo = "https://archive.org/help/wayback_api.php"
    install_instructions = "Built-in Wayback Machine CDX API integration."
    builtin_online_api = True

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        query_target = target.strip()
        try:
            resp = self.http_request(
                "GET",
                "https://web.archive.org/cdx/search/cdx",
                params={
                    "url": query_target,
                    "output": "json",
                    "limit": "15",
                    "fl": "timestamp,original,statuscode,mimetype",
                    "collapse": "timestamp:6",
                },
                timeout=timeout,
            )
            resp.raise_for_status()
            rows = resp.json()
            findings: list[NormalizedFinding] = []
            if isinstance(rows, list) and len(rows) > 1:
                for ts, orig, code, mime in rows[1:]:
                    findings.append(
                        NormalizedFinding(
                            investigation_id=None,
                            engine_name=self.name,
                            finding_category="website",
                            finding_title=f"Archived snapshot ({ts[:4]}-{ts[4:6]}-{ts[6:8]}): {orig}",
                            public_source_url=f"https://web.archive.org/web/{ts}/{orig}",
                            verification_status=VerificationStatus.VERIFIED,
                            confidence_level=ConfidenceLevel.HIGH,
                            confidence_score=0.9,
                            evidence_reference=f"wayback:{ts}",
                            summary=f"HTTP {code} | {mime}",
                        )
                    )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=query_target,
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
                target=query_target,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class DNSDumpsterEngine(BaseOSINTEngine):
    engine_id = "dnsdumpster"
    name = "DNSDumpster"
    category = "website"
    license_name = "DNSDumpster API Terms"
    official_repo = "https://dnsdumpster.com/"
    install_instructions = "Configure DNSDUMPSTER_API_KEY in API Configuration."
    requires_api_key = True
    api_key_providers = ("dnsdumpster",)
    api_key_env_vars = ("DNSDUMPSTER_API_KEY",)

    def execute(self, target: str, *, timeout: float = 12.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        domain = validate_domain(urlparse(target).hostname or target) if "://" in target else validate_domain(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(domain, av, t0)
        api_key = self.repo.resolve_api_key("dnsdumpster")
        try:
            resp = self.http_request(
                "GET",
                f"https://api.dnsdumpster.com/domain/{domain}",
                headers={"X-API-Key": api_key},
                timeout=timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            findings = [
                NormalizedFinding(
                    investigation_id=None,
                    engine_name=self.name,
                    finding_category="dns",
                    finding_title=f"DNSDumpster public DNS dataset for {domain}",
                    public_source_url="https://dnsdumpster.com/",
                    verification_status=VerificationStatus.VERIFIED,
                    confidence_level=ConfidenceLevel.HIGH,
                    confidence_score=0.85,
                    evidence_reference=f"dnsdumpster:{domain}",
                    summary=f"Retrieved DNS sections: {', '.join(data.keys())}",
                    metadata=data,
                )
            ]
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=domain,
                status="completed",
                findings=findings,
                raw_count=1,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=domain,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class SecurityTrailsEngine(BaseOSINTEngine):
    engine_id = "securitytrails"
    name = "SecurityTrails"
    category = "website"
    license_name = "SecurityTrails API Terms"
    official_repo = "https://docs.securitytrails.com/reference"
    install_instructions = "Configure SECURITYTRAILS_API_KEY in API Configuration."
    requires_api_key = True
    api_key_providers = ("securitytrails",)
    api_key_env_vars = ("SECURITYTRAILS_API_KEY",)

    def execute(self, target: str, *, timeout: float = 12.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        domain = validate_domain(urlparse(target).hostname or target) if "://" in target else validate_domain(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(domain, av, t0)
        api_key = self.repo.resolve_api_key("securitytrails")
        try:
            resp = self.http_request(
                "GET",
                f"https://api.securitytrails.com/v1/domain/{domain}",
                headers={"APIKEY": api_key, "Accept": "application/json"},
                timeout=timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            finding = NormalizedFinding(
                investigation_id=None,
                engine_name=self.name,
                finding_category="domain",
                finding_title=f"SecurityTrails domain profile for {domain}",
                public_source_url=f"https://securitytrails.com/domain/{domain}/dns",
                verification_status=VerificationStatus.VERIFIED,
                confidence_level=ConfidenceLevel.HIGH,
                confidence_score=0.9,
                evidence_reference=f"securitytrails:{domain}",
                summary=f"Alexa rank: {data.get('alexa_rank', 'N/A')} | Subdomain count: {data.get('subdomain_count', 'N/A')}",
                metadata=data,
            )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=domain,
                status="completed",
                findings=[finding],
                raw_count=1,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=domain,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class URLhausEngine(BaseOSINTEngine):
    engine_id = "urlhaus"
    name = "URLhaus"
    category = "url"
    license_name = "CC0 / abuse.ch Terms"
    official_repo = "https://urlhaus-api.abuse.ch/"
    install_instructions = (
        "Configure URLHAUS_AUTH_KEY in API Configuration (free Auth-Key from https://auth.abuse.ch/)."
    )
    requires_api_key = True
    api_key_providers = ("urlhaus",)
    api_key_env_vars = ("URLHAUS_AUTH_KEY",)

    def execute(self, target: str, *, timeout: float = 10.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(target, av, t0)
        api_key = self.repo.resolve_api_key("urlhaus")
        is_url = "://" in target
        try:
            headers = {"Auth-Key": api_key} if api_key else {}
            if is_url:
                clean = validate_url(target)
                resp = self.http_request(
                    "POST",
                    "https://urlhaus-api.abuse.ch/v1/url/",
                    headers=headers,
                    data={"url": clean},
                    timeout=timeout,
                )
            else:
                dom = validate_domain(target)
                clean = dom
                resp = self.http_request(
                    "POST",
                    "https://urlhaus-api.abuse.ch/v1/host/",
                    headers=headers,
                    data={"host": dom},
                    timeout=timeout,
                )
            resp.raise_for_status()
            payload = resp.json()
            qstatus = payload.get("query_status", "unknown")
            if qstatus == "ok":
                finding = NormalizedFinding(
                    investigation_id=None,
                    engine_name=self.name,
                    finding_category="url",
                    finding_title=f"URLhaus threat match: {clean}",
                    public_source_url=str(payload.get("urlhaus_reference", "https://urlhaus.abuse.ch/")),
                    verification_status=VerificationStatus.VERIFIED,
                    confidence_level=ConfidenceLevel.HIGH,
                    confidence_score=0.95,
                    evidence_reference=f"urlhaus:{payload.get('id', clean)}",
                    summary=f"Threat: {payload.get('threat', 'N/A')} | Status: {payload.get('url_status', 'N/A')}",
                    metadata=payload,
                )
            else:
                finding = NormalizedFinding(
                    investigation_id=None,
                    engine_name=self.name,
                    finding_category="url",
                    finding_title=f"URLhaus query ({qstatus}): {clean}",
                    public_source_url="https://urlhaus.abuse.ch/",
                    verification_status=VerificationStatus.NO_RESULT,
                    confidence_level=ConfidenceLevel.HIGH,
                    confidence_score=0.85,
                    evidence_reference=f"urlhaus:{clean}",
                    summary="Not listed in URLhaus malware URL database.",
                )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=clean,
                status="completed",
                findings=[finding],
                raw_count=1,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=target,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
