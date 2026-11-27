"""Domain Intelligence Adapters: theHarvester, Amass, Subfinder, DNSx, crt.sh, ICANN RDAP, WHOIS."""

from __future__ import annotations

import json
import time
from typing import Any

from ghost.core.validators import validate_domain
from ghost.osint.engines.base import BaseOSINTEngine
from ghost.osint.models import (
    ConfidenceLevel,
    EngineExecutionResult,
    EngineStatus,
    NormalizedFinding,
    VerificationStatus,
)


class TheHarvesterEngine(BaseOSINTEngine):
    engine_id = "theharvester"
    name = "theHarvester"
    category = "domain"
    license_name = "GPL-2.0"
    official_repo = "https://github.com/laramies/theHarvester"
    install_instructions = "pip install theHarvester (or apt install theharvester on Kali/Debian)"
    binary_names = ("theHarvester", "theharvester")

    def execute(self, target: str, *, timeout: float = 60.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        domain = validate_domain(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(domain, av, t0)
        binary = self._find_binary()
        try:
            rc, stdout, stderr = self.run_subprocess(
                [binary, "-d", domain, "-b", "crtsh,anubis"], timeout=timeout
            )
            hosts = sorted(
                {line.strip().lower() for line in stdout.splitlines() if domain in line.lower() and not line.startswith("[")}
            )
            findings = [
                NormalizedFinding(
                    investigation_id=None,
                    engine_name=self.name,
                    finding_category="domain",
                    finding_title=f"Discovered host/record: {h}",
                    public_source_url=f"https://{h}" if "." in h else "",
                    verification_status=VerificationStatus.UNVERIFIED,
                    confidence_level=ConfidenceLevel.MEDIUM,
                    confidence_score=0.65,
                    evidence_reference=f"theharvester:{domain}",
                )
                for h in hosts[:50]
            ]
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=domain,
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
                target=domain,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class AmassEngine(BaseOSINTEngine):
    engine_id = "amass"
    name = "OWASP Amass"
    category = "domain"
    license_name = "Apache-2.0"
    official_repo = "https://github.com/owasp-amass/amass"
    install_instructions = "go install -v github.com/owasp-amass/amass/v4/...@master"
    binary_names = ("amass",)
    version_args = ("-version",)

    def execute(self, target: str, *, timeout: float = 60.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        domain = validate_domain(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(domain, av, t0)
        binary = self._find_binary()
        try:
            rc, stdout, stderr = self.run_subprocess(
                [binary, "enum", "-passive", "-d", domain], timeout=timeout
            )
            subs = sorted({ln.strip().lower() for ln in stdout.splitlines() if ln.strip().endswith(domain)})
            findings = [
                NormalizedFinding(
                    investigation_id=None,
                    engine_name=self.name,
                    finding_category="domain",
                    finding_title=f"Passive subdomain: {sub}",
                    public_source_url=f"https://{sub}",
                    verification_status=VerificationStatus.UNVERIFIED,
                    confidence_level=ConfidenceLevel.MEDIUM,
                    confidence_score=0.7,
                    evidence_reference=f"amass:{domain}",
                )
                for sub in subs[:100]
            ]
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=domain,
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
                target=domain,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class SubfinderEngine(BaseOSINTEngine):
    engine_id = "subfinder"
    name = "Subfinder"
    category = "domain"
    license_name = "MIT"
    official_repo = "https://github.com/projectdiscovery/subfinder"
    install_instructions = "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    binary_names = ("subfinder",)
    version_args = ("-version",)

    def execute(self, target: str, *, timeout: float = 45.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        domain = validate_domain(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(domain, av, t0)
        binary = self._find_binary()
        try:
            rc, stdout, stderr = self.run_subprocess(
                [binary, "-d", domain, "-silent", "-json"], timeout=timeout
            )
            findings: list[NormalizedFinding] = []
            for line in stdout.splitlines():
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                    host = str(item.get("host", "")).lower()
                    src = str(item.get("source", "subfinder"))
                except json.JSONDecodeError:
                    host = line.strip().lower()
                    src = "subfinder"
                if host:
                    findings.append(
                        NormalizedFinding(
                            investigation_id=None,
                            engine_name=self.name,
                            finding_category="domain",
                            finding_title=f"Passive subdomain: {host}",
                            public_source_url=f"https://{host}",
                            verification_status=VerificationStatus.UNVERIFIED,
                            confidence_level=ConfidenceLevel.MEDIUM,
                            confidence_score=0.7,
                            evidence_reference=f"subfinder:{src}",
                            summary=f"Source: {src}",
                        )
                    )
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=domain,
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
                target=domain,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class DNSxEngine(BaseOSINTEngine):
    engine_id = "dnsx"
    name = "DNSx"
    category = "dns"
    license_name = "MIT"
    official_repo = "https://github.com/projectdiscovery/dnsx"
    install_instructions = "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    binary_names = ("dnsx",)
    version_args = ("-version",)

    def execute(self, target: str, *, timeout: float = 30.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        domain = validate_domain(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(domain, av, t0)
        binary = self._find_binary()
        try:
            proc = self.run_subprocess(
                [binary, "-d", domain, "-a", "-aaaa", "-mx", "-ns", "-txt", "-json", "-silent"],
                timeout=timeout,
            )
            rc, stdout, stderr = proc
            findings: list[NormalizedFinding] = []
            for line in stdout.splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    host = rec.get("host", domain)
                    ips = rec.get("a", []) + rec.get("aaaa", [])
                    findings.append(
                        NormalizedFinding(
                            investigation_id=None,
                            engine_name=self.name,
                            finding_category="dns",
                            finding_title=f"DNSx resolution for {host}",
                            verification_status=VerificationStatus.VERIFIED,
                            confidence_level=ConfidenceLevel.HIGH,
                            confidence_score=0.9,
                            evidence_reference=f"dnsx:{host}",
                            summary=", ".join(ips) if ips else "DNS record resolved",
                            metadata=rec,
                        )
                    )
                except json.JSONDecodeError:
                    continue
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=domain,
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
                target=domain,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class CrtShEngine(BaseOSINTEngine):
    engine_id = "crtsh"
    name = "crt.sh"
    category = "domain"
    license_name = "Public CT Log Search (Sectigo)"
    official_repo = "https://crt.sh/"
    install_instructions = "Built-in HTTP Certificate Transparency client."
    builtin_online_api = True

    @staticmethod
    def parse_ct_json(entries: list[dict[str, Any]], domain: str) -> list[NormalizedFinding]:
        seen: set[str] = set()
        findings: list[NormalizedFinding] = []
        for entry in entries:
            names = str(entry.get("name_value", "")).splitlines()
            issuer = str(entry.get("issuer_name", ""))
            cert_id = entry.get("id", "")
            for raw_name in names:
                cleaned = raw_name.strip().lower().lstrip("*.")
                if not cleaned or cleaned in seen:
                    continue
                if cleaned == domain or cleaned.endswith(f".{domain}"):
                    seen.add(cleaned)
                    findings.append(
                        NormalizedFinding(
                            investigation_id=None,
                            engine_name="crt.sh",
                            finding_category="domain",
                            finding_title=f"CT log domain entry: {cleaned}",
                            public_source_url=f"https://crt.sh/?id={cert_id}" if cert_id else f"https://crt.sh/?q={cleaned}",
                            verification_status=VerificationStatus.VERIFIED,
                            confidence_level=ConfidenceLevel.HIGH,
                            confidence_score=0.85,
                            evidence_reference=f"crtsh:{cert_id}",
                            summary=f"Issued by {issuer[:120]}" if issuer else "Certificate Transparency log entry",
                            metadata={"cert_id": cert_id, "not_after": entry.get("not_after", "")},
                        )
                    )
        return findings

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        domain = validate_domain(target)
        try:
            resp = self.http_request(
                "GET",
                f"https://crt.sh/?q=%25.{domain}&output=json",
                timeout=timeout,
            )
            if resp.status_code == 429:
                return EngineExecutionResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    category=self.category,
                    target=domain,
                    status="rate_limited",
                    warnings=["crt.sh returned HTTP 429 rate limit."],
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                )
            resp.raise_for_status()
            entries = resp.json()
            findings = self.parse_ct_json(entries if isinstance(entries, list) else [], domain)[:100]
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=domain,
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
                target=domain,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class ICANNLookupEngine(BaseOSINTEngine):
    engine_id = "icann_lookup"
    name = "ICANN Lookup (RDAP)"
    category = "domain"
    license_name = "Public ICANN RDAP Standard (RFC 7480-7484)"
    official_repo = "https://lookup.icann.org/"
    install_instructions = "Built-in ICANN RDAP client."
    builtin_online_api = True
    _bootstrap_cache: dict[str, list[str]] | None = None

    def _resolve_rdap_urls(self, domain: str, timeout: float) -> list[str]:
        tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
        urls: list[str] = []
        if ICANNLookupEngine._bootstrap_cache is None:
            try:
                boot_resp = self.http_request(
                    "GET",
                    "https://data.iana.org/rdap/dns.json",
                    headers={"Accept": "application/json"},
                    timeout=min(timeout, 8.0),
                )
                if boot_resp.status_code == 200:
                    mapping: dict[str, list[str]] = {}
                    for tlds, endpoints in boot_resp.json().get("services", []):
                        for t in tlds:
                            mapping[str(t).lower()] = [str(u).rstrip("/") for u in endpoints]
                    ICANNLookupEngine._bootstrap_cache = mapping
            except Exception:
                pass
        if ICANNLookupEngine._bootstrap_cache and tld in ICANNLookupEngine._bootstrap_cache:
            for base in ICANNLookupEngine._bootstrap_cache[tld]:
                urls.append(f"{base}/domain/{domain}")
        urls.append(f"https://rdap.org/domain/{domain}")
        return urls

    def execute(self, target: str, *, timeout: float = 12.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        domain = validate_domain(target)
        try:
            resp = None
            last_exc: Exception | None = None
            rdap_headers = {"Accept": "application/rdap+json, application/json"}
            for candidate_url in self._resolve_rdap_urls(domain, timeout):
                try:
                    r = self.http_request("GET", candidate_url, headers=rdap_headers, timeout=timeout)
                    if r.status_code in {200, 404}:
                        resp = r
                        break
                    r.raise_for_status()
                except Exception as exc:
                    last_exc = exc
                    continue

            if resp is None:
                raise last_exc or RuntimeError("No RDAP endpoint succeeded.")

            if resp.status_code == 404:
                return EngineExecutionResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    category=self.category,
                    target=domain,
                    status="completed",
                    findings=[
                        NormalizedFinding(
                            investigation_id=None,
                            engine_name=self.name,
                            finding_category="domain",
                            finding_title=f"No RDAP record found for {domain}",
                            public_source_url=f"https://lookup.icann.org/en/lookup?name={domain}",
                            verification_status=VerificationStatus.NO_RESULT,
                            confidence_level=ConfidenceLevel.NONE,
                            confidence_score=0.0,
                        )
                    ],
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                )
            data = resp.json()
            statuses = data.get("status", [])
            nameservers = [ns.get("ldhName", "") for ns in data.get("nameservers", []) if ns.get("ldhName")]
            events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if e.get("eventAction")}
            finding = NormalizedFinding(
                investigation_id=None,
                engine_name=self.name,
                finding_category="domain",
                finding_title=f"ICANN RDAP registration profile for {domain}",
                public_source_url=f"https://lookup.icann.org/en/lookup?name={domain}",
                verification_status=VerificationStatus.VERIFIED,
                confidence_level=ConfidenceLevel.HIGH,
                confidence_score=0.95,
                evidence_reference=f"rdap:{domain}",
                summary=f"Statuses: {', '.join(statuses) or 'N/A'} | NS: {', '.join(nameservers[:4])}",
                metadata={"statuses": statuses, "nameservers": nameservers, "events": events},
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


class WhoisEngine(BaseOSINTEngine):
    engine_id = "whois"
    name = "WHOIS"
    category = "domain"
    license_name = "MIT (python-whois)"
    official_repo = "https://github.com/richardpenman/whois"
    install_instructions = "pip install python-whois (or apt install whois)"
    binary_names = ("whois",)
    python_packages = ("whois",)
    version_args = ("--version",)

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        domain = validate_domain(target)
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(domain, av, t0)
        if self.config.offline_mode:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=domain,
                status="offline_skipped",
                warnings=["Offline mode enabled; WHOIS lookup skipped."],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        try:
            registrar = ""
            creation = ""
            expiration = ""
            ns_list: list[str] = []

            try:
                import whois  # type: ignore

                if hasattr(whois, "whois"):
                    w = whois.whois(domain)
                    registrar = str(getattr(w, "registrar", "") or "")
                    creation = str(getattr(w, "creation_date", "") or "")
                    expiration = str(getattr(w, "expiration_date", "") or "")
                    ns = getattr(w, "name_servers", None) or []
                    ns_list = list(ns) if isinstance(ns, (list, set, tuple)) else ([str(ns)] if ns else [])
                elif hasattr(whois, "query"):
                    w = whois.query(domain)
                    if w is not None:
                        registrar = str(getattr(w, "registrar", "") or "")
                        creation = str(getattr(w, "creation_date", "") or "")
                        expiration = str(getattr(w, "expiration_date", "") or "")
                        ns = getattr(w, "name_servers", None) or []
                        ns_list = sorted(str(x) for x in ns) if ns else []
            except Exception:
                pass

            if not registrar and not creation and not ns_list:
                binary = self._find_binary()
                if not binary:
                    raise RuntimeError("No working python-whois or whois CLI lookup available.")
                rc, stdout, stderr = self.run_subprocess([binary, domain], timeout=timeout)
                if rc != 0 and not stdout.strip():
                    raise RuntimeError(stderr.strip() or f"whois exited with code {rc}")
                for line in stdout.splitlines():
                    low = line.lower()
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    v = v.strip()
                    kl = k.strip().lower()
                    if kl in {"registrar", "sponsoring registrar"} and not registrar:
                        registrar = v
                    elif kl in {"creation date", "created", "registered on"} and not creation:
                        creation = v
                    elif kl in {"registry expiry date", "registrar registration expiration date", "expiry date", "expires"} and not expiration:
                        expiration = v
                    elif kl in {"name server", "nserver"} and v:
                        ns_list.append(v.lower())

            finding = NormalizedFinding(
                investigation_id=None,
                engine_name=self.name,
                finding_category="domain",
                finding_title=f"WHOIS record for {domain}",
                public_source_url=f"https://who.is/whois/{domain}",
                verification_status=VerificationStatus.VERIFIED,
                confidence_level=ConfidenceLevel.HIGH,
                confidence_score=0.9,
                evidence_reference=f"whois:{domain}",
                summary=f"Registrar: {registrar or 'N/A'} | Created: {creation[:24] or 'N/A'} | Expires: {expiration[:24] or 'N/A'}",
                metadata={
                    "registrar": registrar,
                    "creation_date": creation,
                    "expiration_date": expiration,
                    "name_servers": ns_list,
                },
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
