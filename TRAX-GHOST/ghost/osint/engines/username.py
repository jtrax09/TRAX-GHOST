"""Username Intelligence Engine Adapters: Sherlock, Maigret, WhatsMyName, Blackbird, Social Analyzer."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from ghost.osint.engines.base import BaseOSINTEngine
from ghost.osint.models import (
    ConfidenceLevel,
    EngineExecutionResult,
    EngineStatus,
    NormalizedFinding,
    VerificationStatus,
)


URL_EXTRACT_RE = re.compile(r"https?://[^\s\]\"'<>]+")


class SherlockEngine(BaseOSINTEngine):
    engine_id = "sherlock"
    name = "Sherlock"
    category = "username"
    license_name = "MIT"
    official_repo = "https://github.com/sherlock-project/sherlock"
    install_instructions = "pip install sherlock-project"
    binary_names = ("sherlock",)
    python_packages = ("sherlock_project",)

    @staticmethod
    def parse_output(raw_text: str, username: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        for line in raw_text.splitlines():
            clean = line.strip()
            if not clean or "http" not in clean:
                continue
            m = URL_EXTRACT_RE.search(clean)
            if not m:
                continue
            url = m.group(0).rstrip(".,)")
            site = clean.split(":", 1)[0].lstrip("[+] ").strip() or "Public Profile"
            findings.append(
                NormalizedFinding(
                    investigation_id=None,
                    engine_name="Sherlock",
                    finding_category="username",
                    finding_title=f"Possible username match on {site}: {username}",
                    public_source_url=url,
                    verification_status=VerificationStatus.POSSIBLE_MATCH,
                    confidence_level=ConfidenceLevel.MEDIUM,
                    confidence_score=0.55,
                    evidence_reference=f"sherlock:{username}:{site}",
                    error_or_limitation="A username match is not proof of identity.",
                    summary=f"Sherlock found HTTP profile URL {url}",
                )
            )
        return findings

    def execute(self, target: str, *, timeout: float = 45.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(target, av, t0)
        if self.config.offline_mode:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=target,
                status="offline_skipped",
                warnings=["Offline mode enabled; Sherlock live web queries skipped."],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        binary = self._find_binary()
        with tempfile.TemporaryDirectory() as tmpdir:
            cmd = (
                [binary, target, "--print-found", "--timeout", "8", "--folderoutput", tmpdir]
                if binary
                else [sys.executable, "-m", "sherlock_project", target, "--print-found", "--timeout", "8", "--folderoutput", tmpdir]
            )
            try:
                rc, stdout, stderr = self.run_subprocess(cmd, timeout=timeout)
                findings = self.parse_output(stdout, target)
                return EngineExecutionResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    category=self.category,
                    target=target,
                    status="completed" if rc == 0 or findings else "error",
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
                    target=target,
                    status="error",
                    errors=[str(exc)],
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                )


class MaigretEngine(BaseOSINTEngine):
    engine_id = "maigret"
    name = "Maigret"
    category = "username"
    license_name = "MIT"
    official_repo = "https://github.com/soxoj/maigret"
    install_instructions = "pip install maigret"
    binary_names = ("maigret",)
    python_packages = ("maigret",)

    @staticmethod
    def parse_json_report(json_data: dict[str, Any], username: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        for site_name, entry in json_data.items():
            if not isinstance(entry, dict):
                continue
            status_obj = entry.get("status") or {}
            status_str = str(status_obj.get("status", "")).lower()
            url = str(entry.get("url_user") or entry.get("url_main") or "")
            if status_str == "claimed" and url:
                findings.append(
                    NormalizedFinding(
                        investigation_id=None,
                        engine_name="Maigret",
                        finding_category="username",
                        finding_title=f"Possible username match on {site_name}: {username}",
                        public_source_url=url,
                        verification_status=VerificationStatus.POSSIBLE_MATCH,
                        confidence_level=ConfidenceLevel.MEDIUM,
                        confidence_score=0.6,
                        evidence_reference=f"maigret:{username}:{site_name}",
                        error_or_limitation="A username match is not proof of identity.",
                        summary=f"Maigret claimed profile on {site_name}",
                        metadata={"tags": status_obj.get("tags", [])},
                    )
                )
        return findings

    def execute(self, target: str, *, timeout: float = 60.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(target, av, t0)
        if self.config.offline_mode:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=target,
                status="offline_skipped",
                warnings=["Offline mode enabled; Maigret skipped."],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        binary = self._find_binary()
        with tempfile.TemporaryDirectory() as tmpdir:
            cmd = (
                [binary, target, "--json", "simple", "--no-progressbar", "--folderoutput", tmpdir, "--timeout", "8"]
                if binary
                else [sys.executable, "-m", "maigret", target, "--json", "simple", "--no-progressbar", "--folderoutput", tmpdir, "--timeout", "8"]
            )
            try:
                rc, stdout, stderr = self.run_subprocess(cmd, timeout=timeout)
                findings: list[NormalizedFinding] = []
                json_files = list(Path(tmpdir).glob("*.json"))
                if json_files:
                    data = json.loads(json_files[0].read_text(encoding="utf-8"))
                    findings = self.parse_json_report(data, target)
                else:
                    findings = SherlockEngine.parse_output(stdout, target)
                    for f in findings:
                        f.engine_name = "Maigret"
                return EngineExecutionResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    category=self.category,
                    target=target,
                    status="completed" if rc == 0 or findings else "error",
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
                    target=target,
                    status="error",
                    errors=[str(exc)],
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                )


class WhatsMyNameEngine(BaseOSINTEngine):
    engine_id = "whatsmyname"
    name = "WhatsMyName"
    category = "username"
    license_name = "MIT / CC-BY-SA-4.0"
    official_repo = "https://github.com/WebBreacher/WhatsMyName"
    install_instructions = (
        "Download official wmn-data.json into TRAX-GHOST/data/wmn-data.json from "
        "https://github.com/WebBreacher/WhatsMyName or install whatsmyname CLI."
    )
    binary_names = ("whatsmyname",)

    def _local_dataset_path(self) -> Path | None:
        candidate = self.config.root_dir / "data" / "wmn-data.json"
        return candidate if candidate.is_file() else None

    def check_availability(self):
        av = super().check_availability()
        ds = self._local_dataset_path()
        if not av.installed and ds is not None:
            av.installed = True
            av.status = EngineStatus.READY
            av.executable_or_package = str(ds)
            av.version = "wmn-data.json"
            av.missing_dependencies = []
        return av

    def execute(self, target: str, *, timeout: float = 45.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(target, av, t0)
        if self.config.offline_mode:
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=target,
                status="offline_skipped",
                warnings=["Offline mode enabled; WhatsMyName live checks skipped."],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        ds = self._local_dataset_path()
        if ds is not None:
            try:
                raw = json.loads(ds.read_text(encoding="utf-8"))
                sites = raw.get("sites", [])[:25]
                findings: list[NormalizedFinding] = []
                for site in sites:
                    uri_check = str(site.get("uri_check", "")).replace("{account}", target)
                    if not uri_check.startswith(("http://", "https://")):
                        continue
                    try:
                        resp = self.http_request("GET", uri_check, timeout=5.0)
                        e_code = site.get("e_code")
                        e_str = str(site.get("e_string", ""))
                        m_str = str(site.get("m_string", ""))
                        if resp.status_code == e_code and (not e_str or e_str in resp.text) and (not m_str or m_str not in resp.text):
                            pretty = str(site.get("uri_pretty") or uri_check).replace("{account}", target)
                            findings.append(
                                NormalizedFinding(
                                    investigation_id=None,
                                    engine_name="WhatsMyName",
                                    finding_category="username",
                                    finding_title=f"Possible username match on {site.get('name', 'Site')}: {target}",
                                    public_source_url=pretty,
                                    verification_status=VerificationStatus.POSSIBLE_MATCH,
                                    confidence_level=ConfidenceLevel.MEDIUM,
                                    confidence_score=0.65,
                                    evidence_reference=f"wmn:{site.get('name')}:{target}",
                                    error_or_limitation="A username match is not proof of identity.",
                                    summary=f"Matched WhatsMyName e_code={e_code} rule",
                                )
                            )
                    except Exception:
                        continue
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

        binary = self._find_binary()
        rc, stdout, stderr = self.run_subprocess([binary, "-u", target], timeout=timeout)
        findings = SherlockEngine.parse_output(stdout, target)
        for f in findings:
            f.engine_name = "WhatsMyName"
        return EngineExecutionResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            category=self.category,
            target=target,
            status="completed" if rc == 0 else "error",
            findings=findings,
            errors=[stderr.strip()] if rc != 0 and stderr.strip() else [],
            raw_count=len(findings),
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )


class BlackbirdEngine(BaseOSINTEngine):
    engine_id = "blackbird"
    name = "Blackbird"
    category = "username"
    license_name = "MIT"
    official_repo = "https://github.com/p1ngul1n0/blackbird"
    install_instructions = "git clone https://github.com/p1ngul1n0/blackbird && pip install -r requirements.txt"
    binary_names = ("blackbird",)

    def execute(self, target: str, *, timeout: float = 45.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(target, av, t0)
        binary = self._find_binary()
        try:
            rc, stdout, stderr = self.run_subprocess([binary, "-u", target, "--json"], timeout=timeout)
            findings = SherlockEngine.parse_output(stdout, target)
            for f in findings:
                f.engine_name = "Blackbird"
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=target,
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
                target=target,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )


class SocialAnalyzerEngine(BaseOSINTEngine):
    engine_id = "social_analyzer"
    name = "Social Analyzer"
    category = "username"
    license_name = "GPL-3.0"
    official_repo = "https://github.com/qeeqbox/social-analyzer"
    install_instructions = "pip install social-analyzer"
    binary_names = ("social-analyzer",)
    python_packages = ("social_analyzer",)

    @staticmethod
    def parse_json_output(raw_text: str, username: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError:
            return SherlockEngine.parse_output(raw_text, username)
        items = payload.get("detected", []) if isinstance(payload, dict) else []
        for item in items:
            if not isinstance(item, dict):
                continue
            url = str(item.get("link", ""))
            title = str(item.get("title") or item.get("website") or "Profile")
            rate = float(item.get("rate", 50)) / 100.0
            if url:
                findings.append(
                    NormalizedFinding(
                        investigation_id=None,
                        engine_name="Social Analyzer",
                        finding_category="username",
                        finding_title=f"Possible username match on {title}: {username}",
                        public_source_url=url,
                        verification_status=VerificationStatus.POSSIBLE_MATCH,
                        confidence_level=ConfidenceLevel.HIGH if rate >= 0.75 else ConfidenceLevel.MEDIUM,
                        confidence_score=min(0.95, max(0.2, rate)),
                        evidence_reference=f"social_analyzer:{username}",
                        error_or_limitation="A username match is not proof of identity.",
                        summary=f"Social Analyzer confidence {rate*100:.0f}%",
                    )
                )
        return findings

    def execute(self, target: str, *, timeout: float = 45.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(target, av, t0)
        binary = self._find_binary()
        cmd = (
            [binary, "--username", target, "--output", "json", "--silent"]
            if binary
            else [sys.executable, "-m", "social_analyzer", "--username", target, "--output", "json", "--silent"]
        )
        try:
            rc, stdout, stderr = self.run_subprocess(cmd, timeout=timeout)
            findings = self.parse_json_output(stdout, target)
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=target,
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
                target=target,
                status="error",
                errors=[str(exc)],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
