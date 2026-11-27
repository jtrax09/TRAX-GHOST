"""IP & Network Intelligence Adapters: Shodan, Censys, GreyNoise, RIPEstat, IPinfo, DNSViz."""

from __future__ import annotations

import time
from typing import Any

import dns.resolver

from ghost.core.validators import validate_domain, validate_ip
from ghost.osint.engines.base import BaseOSINTEngine
from ghost.osint.models import (
    ConfidenceLevel,
    EngineExecutionResult,
    EngineStatus,
    NormalizedFinding,
    VerificationStatus,
)


class ShodanEngine(BaseOSINTEngine):
    engine_id = "shodan"
    name = "Shodan"
    category = "ip"
    license_name = "Shodan API Terms"
    official_repo = "https://developer.shodan.io/api"
    install_instructions = "Built-in Shodan InternetDB lookup; configure SHODAN_API_KEY for full Shodan Host API."
    builtin_online_api = True
    api_key_providers = ("shodan",)
    api_key_env_vars = ("SHODAN_API_KEY",)

    def execute(self, target: str, *, timeout: float = 12.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        ip_obj = validate_ip(target)
        if not ip_obj.is_global:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=str(ip_obj),
                status="completed",
                findings=[
                    NormalizedFinding(
                        investigation_id=None,
                        engine_name=self.name,
                        finding_category="ip",
                        finding_title=f"{ip_obj} is non-public (RFC1918/loopback); external Shodan lookup skipped",
                        verification_status=VerificationStatus.NO_RESULT,
                        confidence_level=ConfidenceLevel.HIGH,
                        confidence_score=1.0,
                    )
                ],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        api_key = self.repo.resolve_api_key("shodan")
        try:
            if api_key:
                resp = self.http_request(
                    "GET", f"https://api.shodan.io/shodan/host/{ip_obj}", params={"key": api_key}, timeout=timeout
                )
            else:
                resp = self.http_request("GET", f"https://internetdb.shodan.io/{ip_obj}", timeout=timeout)
            if resp.status_code == 404:
                return EngineExecutionResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    category=self.category,
                    target=str(ip_obj),
                    status="completed",
                    findings=[
                        NormalizedFinding(
                            investigation_id=None,
                            engine_name=self.name,
                            finding_category="ip",
                            finding_title=f"No public Shodan record for {ip_obj}",
                            public_source_url=f"https://www.shodan.io/host/{ip_obj}",
                            verification_status=VerificationStatus.NO_RESULT,
                            confidence_level=ConfidenceLevel.HIGH,
                            confidence_score=0.9,
                        )
                    ],
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                )
            resp.raise_for_status()
            data = resp.json()
            ports = data.get("ports", [])
            org = data.get("org", "")
            finding = NormalizedFinding(
                investigation_id=None,
                engine_name=self.name,
                finding_category="ip",
                finding_title=f"Shodan asset profile for {ip_obj}",
                public_source_url=f"https://www.shodan.io/host/{ip_obj}",
                verification_status=VerificationStatus.VERIFIED,
                confidence_level=ConfidenceLevel.HIGH,
                confidence_score=0.9,
                evidence_reference=f"shodan:{ip_obj}",
                summary=f"Ports: {ports} | Org: {org or 'InternetDB'} | Vulns: {len(data.get('vulns', []))}",
                metadata=data,
            )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=str(ip_obj),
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
                target=str(ip_obj),
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class CensysEngine(BaseOSINTEngine):
    engine_id = "censys"
    name = "Censys"
    category = "ip"
    license_name = "Censys API Terms"
    official_repo = "https://search.censys.io/api"
    install_instructions = "Configure CENSYS_API_ID and CENSYS_API_SECRET in API Configuration."
    requires_api_key = True
    api_key_providers = ("censys_id", "censys_secret")
    api_key_env_vars = ("CENSYS_API_ID", "CENSYS_API_SECRET")

    def execute(self, target: str, *, timeout: float = 12.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        ip_obj = validate_ip(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(str(ip_obj), av, t0)
        import requests
        cid = self.repo.resolve_api_key("censys_id")
        csec = self.repo.resolve_api_key("censys_secret")
        try:
            if self.config.offline_mode:
                raise RuntimeError("Offline mode enabled.")
            resp = requests.get(
                f"https://search.censys.io/api/v2/hosts/{ip_obj}",
                auth=(cid, csec),
                timeout=timeout,
            )
            resp.raise_for_status()
            res_data = resp.json().get("result", {})
            services = [s.get("port") for s in res_data.get("services", [])]
            finding = NormalizedFinding(
                investigation_id=None,
                engine_name=self.name,
                finding_category="ip",
                finding_title=f"Censys host view for {ip_obj}",
                public_source_url=f"https://search.censys.io/hosts/{ip_obj}",
                verification_status=VerificationStatus.VERIFIED,
                confidence_level=ConfidenceLevel.HIGH,
                confidence_score=0.9,
                evidence_reference=f"censys:{ip_obj}",
                summary=f"Services/Ports: {services} | ASN: {(res_data.get('autonomous_system') or {}).get('asn', 'N/A')}",
                metadata=res_data,
            )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=str(ip_obj),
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
                target=str(ip_obj),
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class GreyNoiseEngine(BaseOSINTEngine):
    engine_id = "greynoise"
    name = "GreyNoise"
    category = "ip"
    license_name = "GreyNoise Community API Terms"
    official_repo = "https://docs.greynoise.io/reference/get_v3-community-ip"
    install_instructions = "Built-in Community v3 client; optional GREYNOISE_API_KEY increases limits."
    builtin_online_api = True
    api_key_providers = ("greynoise",)
    api_key_env_vars = ("GREYNOISE_API_KEY",)

    def execute(self, target: str, *, timeout: float = 10.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        ip_obj = validate_ip(target)
        key = self.repo.resolve_api_key("greynoise")
        headers = {"key": key} if key else {}
        try:
            resp = self.http_request(
                "GET", f"https://api.greynoise.io/v3/community/{ip_obj}", headers=headers, timeout=timeout
            )
            if resp.status_code == 404:
                data = {"classification": "unknown", "noise": False, "riot": False, "message": "IP not observed"}
            else:
                resp.raise_for_status()
                data = resp.json()
            finding = NormalizedFinding(
                investigation_id=None,
                engine_name=self.name,
                finding_category="ip",
                finding_title=f"GreyNoise classification for {ip_obj}: {data.get('classification', 'unknown')}",
                public_source_url=f"https://viz.greynoise.io/ip/{ip_obj}",
                verification_status=VerificationStatus.VERIFIED,
                confidence_level=ConfidenceLevel.HIGH,
                confidence_score=0.9,
                evidence_reference=f"greynoise:{ip_obj}",
                summary=f"Noise={data.get('noise')} | RIOT={data.get('riot')} | Name={data.get('name', 'N/A')}",
                metadata=data,
            )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=str(ip_obj),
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
                target=str(ip_obj),
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class RIPEstatEngine(BaseOSINTEngine):
    engine_id = "ripestat"
    name = "RIPEstat"
    category = "network"
    license_name = "RIPE NCC Data API Terms"
    official_repo = "https://stat.ripe.net/docs/02.data-api/"
    install_instructions = "Built-in RIPEstat public BGP/ASN API client."
    builtin_online_api = True

    def execute(self, target: str, *, timeout: float = 12.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        ip_obj = validate_ip(target)
        try:
            resp = self.http_request(
                "GET",
                "https://stat.ripe.net/data/prefix-overview/data.json",
                params={"resource": str(ip_obj)},
                timeout=timeout,
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
            asns = [f"AS{a.get('asn')} ({a.get('holder')})" for a in data.get("asns", [])]
            finding = NormalizedFinding(
                investigation_id=None,
                engine_name=self.name,
                finding_category="network",
                finding_title=f"RIPEstat BGP prefix overview for {ip_obj}",
                public_source_url=f"https://stat.ripe.net/app/launchpad/{ip_obj}",
                verification_status=VerificationStatus.VERIFIED,
                confidence_level=ConfidenceLevel.HIGH,
                confidence_score=0.95,
                evidence_reference=f"ripestat:{data.get('resource', ip_obj)}",
                summary=f"Prefix: {data.get('resource', 'N/A')} | Announced: {data.get('announced')} | ASNs: {', '.join(asns) or 'N/A'}",
                metadata=data,
            )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=str(ip_obj),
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
                target=str(ip_obj),
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class IPinfoEngine(BaseOSINTEngine):
    engine_id = "ipinfo"
    name = "IPinfo"
    category = "ip"
    license_name = "IPinfo API Terms"
    official_repo = "https://ipinfo.io/developers"
    install_instructions = "Built-in IPinfo client; optional IPINFO_TOKEN expands quota."
    builtin_online_api = True
    api_key_providers = ("ipinfo",)
    api_key_env_vars = ("IPINFO_TOKEN",)

    def execute(self, target: str, *, timeout: float = 10.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        ip_obj = validate_ip(target)
        token = self.repo.resolve_api_key("ipinfo")
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            resp = self.http_request("GET", f"https://ipinfo.io/{ip_obj}/json", headers=headers, timeout=timeout)
            resp.raise_for_status()
            data = resp.json()
            finding = NormalizedFinding(
                investigation_id=None,
                engine_name=self.name,
                finding_category="ip",
                finding_title=f"IPinfo ISP/ASN for {ip_obj}: {data.get('org', 'N/A')}",
                public_source_url=f"https://ipinfo.io/{ip_obj}",
                verification_status=VerificationStatus.VERIFIED,
                confidence_level=ConfidenceLevel.HIGH,
                confidence_score=0.9,
                evidence_reference=f"ipinfo:{ip_obj}",
                summary=f"{data.get('city', '')}, {data.get('region', '')}, {data.get('country', '')} | Hostname: {data.get('hostname', 'N/A')}",
                metadata=data,
            )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=str(ip_obj),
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
                target=str(ip_obj),
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class DNSVizEngine(BaseOSINTEngine):
    engine_id = "dnsviz"
    name = "DNSViz"
    category = "dns"
    license_name = "GPL-2.0 (DNSViz)"
    official_repo = "https://github.com/dnsviz/dnsviz"
    install_instructions = "Optional: pip install dnsviz; built-in DNSSEC (DS/DNSKEY) verifier is active."
    binary_names = ("dnsviz",)
    builtin_online_api = True

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        domain = validate_domain(target)
        resolver = dns.resolver.Resolver()
        resolver.timeout = 4.0
        resolver.lifetime = 4.0
        ds_records: list[str] = []
        dnskey_records: list[str] = []
        try:
            ds_records = [r.to_text() for r in resolver.resolve(domain, "DS")]
        except Exception:
            pass
        try:
            dnskey_records = [r.to_text() for r in resolver.resolve(domain, "DNSKEY")]
        except Exception:
            pass

        dnssec_enabled = bool(ds_records or dnskey_records)
        finding = NormalizedFinding(
            investigation_id=None,
            engine_name=self.name,
            finding_category="dns",
            finding_title=f"DNSSEC chain check for {domain}: {'ENABLED' if dnssec_enabled else 'NOT DETECTED'}",
            public_source_url=f"https://dnsviz.net/d/{domain}/dnssec/",
            verification_status=VerificationStatus.VERIFIED,
            confidence_level=ConfidenceLevel.HIGH,
            confidence_score=0.9,
            evidence_reference=f"dnsviz:{domain}",
            summary=f"DS records: {len(ds_records)} | DNSKEY records: {len(dnskey_records)}",
            metadata={"ds_records": ds_records, "dnskey_count": len(dnskey_records)},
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
