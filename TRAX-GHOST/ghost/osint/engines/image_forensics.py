"""Image & Digital Forensics OSINT Adapters: ExifTool (+Pillow), Google Lens, TinEye, InVID-WeVerify, ArchiveWeb.page."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from PIL import ExifTags, Image

from ghost.core.validators import validate_existing_file
from ghost.modules.files.toolkit import compute_file_hashes, detect_file_signature
from ghost.osint.engines.base import BaseOSINTEngine
from ghost.osint.models import (
    ConfidenceLevel,
    EngineExecutionResult,
    EngineStatus,
    NormalizedFinding,
    VerificationStatus,
)


PRIVACY_METADATA_NOTICE = (
    "Do not infer a person's identity or precise location from metadata without explicit authorization."
)


class ExifToolEngine(BaseOSINTEngine):
    engine_id = "exiftool"
    name = "ExifTool"
    category = "image"
    license_name = "Artistic-1.0 / GPL-1.0+ (ExifTool) & HPND (Pillow fallback)"
    official_repo = "https://exiftool.org/"
    install_instructions = (
        "Optional external binary: winget install OliverBetz.ExifTool (Windows) | "
        "apt install libimage-exiftool-perl (Linux) | Built-in Pillow EXIF extractor is active."
    )
    binary_names = ("exiftool",)
    python_packages = ("PIL",)
    version_args = ("-ver",)

    @staticmethod
    def extract_pillow_metadata(path: Path) -> dict[str, Any]:
        meta: dict[str, Any] = {}
        try:
            with Image.open(path) as img:
                meta["format"] = img.format
                meta["mode"] = img.mode
                meta["width"], meta["height"] = img.size
                exif = img.getexif()
                if exif:
                    exif_dict: dict[str, Any] = {}
                    for tag_id, value in exif.items():
                        tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        # Redact raw GPS tags by summarizing presence only to avoid unintended location inference
                        if "GPS" in str(tag_name):
                            exif_dict[tag_name] = "[GPS_TAG_PRESENT - authorization required]"
                        else:
                            exif_dict[tag_name] = str(value)[:180]
                    meta["exif"] = exif_dict
        except Exception as exc:
            meta["image_parse_note"] = str(exc)
        return meta

    def execute(self, target: str, *, timeout: float = 20.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        path = validate_existing_file(target)
        hashes = compute_file_hashes(path)
        sig = detect_file_signature(path)
        binary = self._find_binary()
        engine_used = "Pillow EXIF"
        meta: dict[str, Any] = {}

        if binary:
            try:
                rc, stdout, _ = self.run_subprocess([binary, "-j", "-G", str(path)], timeout=timeout)
                if rc == 0 and stdout.strip():
                    parsed = json.loads(stdout)
                    if isinstance(parsed, list) and parsed:
                        meta = parsed[0]
                        engine_used = "ExifTool CLI"
            except Exception:
                pass

        if not meta:
            meta = self.extract_pillow_metadata(path)

        evidence_ref = f"ev:{hashes['sha256'][:16]}"
        self.repo.save_evidence(
            investigation_id=int(options["investigation_id"]) if options and options.get("investigation_id") else None,
            evidence_ref=evidence_ref,
            file_name=path.name,
            file_path=str(path),
            sha256=hashes["sha256"],
            sha512=hashes["sha512"],
            metadata=meta,
            notes=(options or {}).get("notes", ""),
        )

        finding = NormalizedFinding(
            investigation_id=None,
            engine_name=self.name,
            finding_category="image",
            finding_title=f"Metadata & integrity extracted ({engine_used}): {path.name}",
            verification_status=VerificationStatus.VERIFIED,
            confidence_level=ConfidenceLevel.HIGH,
            confidence_score=0.95,
            evidence_reference=evidence_ref,
            error_or_limitation=PRIVACY_METADATA_NOTICE,
            summary=f"Signature: {sig} | SHA-256: {hashes['sha256'][:24]}... | Keys: {len(meta)}",
            metadata={"hashes": hashes, "signature": sig, "extracted": meta},
        )
        return EngineExecutionResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            category=self.category,
            target=str(path),
            status="completed",
            findings=[finding],
            raw_count=1,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )


class GoogleLensEngine(BaseOSINTEngine):
    engine_id = "google_lens"
    name = "Google Lens (SerpApi)"
    category = "image"
    license_name = "Commercial API / Google Lens Terms"
    official_repo = "https://serpapi.com/google-lens-api"
    install_instructions = "Configure SERPAPI_API_KEY in API Configuration for official Google Lens API queries."
    requires_api_key = True
    api_key_providers = ("google_lens",)
    api_key_env_vars = ("SERPAPI_API_KEY",)

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(target, av, t0)
        if not target.startswith(("http://", "https://")):
            return EngineExecutionResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                category=self.category,
                target=target,
                status="completed",
                findings=[
                    NormalizedFinding(
                        investigation_id=None,
                        engine_name=self.name,
                        finding_category="image",
                        finding_title="Google Lens local file workflow prepared (local image not uploaded automatically)",
                        public_source_url="https://lens.google.com/",
                        verification_status=VerificationStatus.UNVERIFIED,
                        confidence_level=ConfidenceLevel.LOW,
                        confidence_score=0.25,
                        error_or_limitation="Local files are not uploaded externally without explicit public URL.",
                    )
                ],
                raw_count=1,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        api_key = self.repo.resolve_api_key("google_lens")
        try:
            resp = self.http_request(
                "GET",
                "https://serpapi.com/search.json",
                params={"engine": "google_lens", "url": target, "api_key": api_key},
                timeout=timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            matches = data.get("visual_matches", [])[:10]
            findings = [
                NormalizedFinding(
                    investigation_id=None,
                    engine_name=self.name,
                    finding_category="image",
                    finding_title=str(m.get("title", "Visual Match")),
                    public_source_url=str(m.get("link", "")),
                    verification_status=VerificationStatus.POSSIBLE_MATCH,
                    confidence_level=ConfidenceLevel.MEDIUM,
                    confidence_score=0.65,
                    evidence_reference=f"google_lens:{m.get('position', 0)}",
                    error_or_limitation=PRIVACY_METADATA_NOTICE,
                    summary=f"Source: {m.get('source', 'N/A')}",
                )
                for m in matches
            ]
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


class TinEyeEngine(BaseOSINTEngine):
    engine_id = "tineye"
    name = "TinEye"
    category = "image"
    license_name = "Commercial TinEye API"
    official_repo = "https://services.tineye.com/developers/tineyeapi/overview.html"
    install_instructions = "Configure TINEYE_API_KEY in API Configuration (official TinEye API)."
    requires_api_key = True
    api_key_providers = ("tineye",)
    api_key_env_vars = ("TINEYE_API_KEY",)

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        av = self.check_availability()
        if av.status != EngineStatus.READY:
            return self._unavailable_result(target, av, t0)
        api_key = self.repo.resolve_api_key("tineye")
        try:
            resp = self.http_request(
                "GET",
                "https://api.tineye.com/rest/search/",
                headers={"X-API-Key": api_key},
                params={"image_url": target},
                timeout=timeout,
            )
            resp.raise_for_status()
            matches = resp.json().get("results", {}).get("matches", [])[:10]
            findings = [
                NormalizedFinding(
                    investigation_id=None,
                    engine_name=self.name,
                    finding_category="image",
                    finding_title=f"TinEye domain match: {m.get('domain', 'unknown')}",
                    public_source_url=str((m.get("backlinks") or [{}])[0].get("url", "")),
                    verification_status=VerificationStatus.POSSIBLE_MATCH,
                    confidence_level=ConfidenceLevel.MEDIUM,
                    confidence_score=0.75,
                    evidence_reference=f"tineye:{m.get('image_url', '')}",
                    error_or_limitation=PRIVACY_METADATA_NOTICE,
                )
                for m in matches
            ]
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


class InVIDWeVerifyEngine(BaseOSINTEngine):
    engine_id = "invid_weverify"
    name = "InVID-WeVerify"
    category = "evidence"
    license_name = "Apache-2.0 / Verification Workflow"
    official_repo = "https://www.invid-project.eu/tools-and-services/invid-verification-plugin/"
    install_instructions = "Built-in local verification package generator; pair with official InVID-WeVerify browser extension."
    builtin_local = True

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        path = validate_existing_file(target)
        hashes = compute_file_hashes(path)
        sig = detect_file_signature(path)
        evidence_ref = f"invid:{hashes['sha256'][:16]}"
        self.repo.save_evidence(
            investigation_id=int(options["investigation_id"]) if options and options.get("investigation_id") else None,
            evidence_ref=evidence_ref,
            file_name=path.name,
            file_path=str(path),
            sha256=hashes["sha256"],
            sha512=hashes["sha512"],
            metadata={"signature": sig, "workflow": "InVID-WeVerify"},
            notes=(options or {}).get("notes", ""),
        )
        finding = NormalizedFinding(
            investigation_id=None,
            engine_name=self.name,
            finding_category="evidence",
            finding_title=f"Verification evidence manifest created for {path.name}",
            public_source_url="https://weverify.eu/verification-plugin/",
            verification_status=VerificationStatus.VERIFIED,
            confidence_level=ConfidenceLevel.HIGH,
            confidence_score=0.95,
            evidence_reference=evidence_ref,
            error_or_limitation=PRIVACY_METADATA_NOTICE,
            summary=f"Read-only evidence preserved; SHA-256={hashes['sha256']}",
            metadata={"hashes": hashes, "signature": sig},
        )
        return EngineExecutionResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            category=self.category,
            target=str(path),
            status="completed",
            findings=[finding],
            raw_count=1,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )


class ArchiveWebEngine(BaseOSINTEngine):
    engine_id = "archiveweb"
    name = "ArchiveWeb.page"
    category = "evidence"
    license_name = "Apache-2.0 (Webrecorder)"
    official_repo = "https://github.com/webrecorder/archiveweb.page"
    install_instructions = "Built-in web-evidence manifest generator; optional ArchiveWeb.page extension for WACZ capture."
    builtin_local = True

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        finding = NormalizedFinding(
            investigation_id=None,
            engine_name=self.name,
            finding_category="evidence",
            finding_title=f"ArchiveWeb.page preservation reference prepared for {target}",
            public_source_url="https://archiveweb.page/",
            verification_status=VerificationStatus.VERIFIED,
            confidence_level=ConfidenceLevel.HIGH,
            confidence_score=0.9,
            evidence_reference=f"archiveweb:{target}",
            summary="Use ArchiveWeb.page or ReplayWeb.page locally to seal signed WACZ web captures.",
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
