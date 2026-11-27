"""Repository layer for OSINT investigations, findings, evidence, reports, and API settings."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import desc

from ghost.osint.db.models import (
    OSINTAPISetting,
    OSINTEngineRecord,
    OSINTEvidence,
    OSINTExecutionLog,
    OSINTFinding,
    OSINTInvestigation,
    OSINTReport,
    OSINTSource,
)
from ghost.osint.db.session import OSINTDatabase
from ghost.osint.models import EngineAvailability, NormalizedFinding


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


DEFAULT_API_PROVIDERS: list[tuple[str, str, int, float]] = [
    ("hibp", "HIBP_API_KEY", 10, 10.0),
    ("epieos", "EPIEOS_API_KEY", 15, 10.0),
    ("virustotal", "VT_API_KEY", 4, 12.0),
    ("urlscan", "URLSCAN_API_KEY", 20, 12.0),
    ("urlhaus", "URLHAUS_AUTH_KEY", 20, 10.0),
    ("dnsdumpster", "DNSDUMPSTER_API_KEY", 15, 10.0),
    ("securitytrails", "SECURITYTRAILS_API_KEY", 10, 10.0),
    ("shodan", "SHODAN_API_KEY", 20, 10.0),
    ("censys_id", "CENSYS_API_ID", 15, 10.0),
    ("censys_secret", "CENSYS_API_SECRET", 15, 10.0),
    ("greynoise", "GREYNOISE_API_KEY", 30, 10.0),
    ("ipinfo", "IPINFO_TOKEN", 60, 8.0),
    ("tineye", "TINEYE_API_KEY", 20, 10.0),
    ("google_lens", "SERPAPI_API_KEY", 20, 10.0),
]

API_PROVIDER_DOCS: dict[str, tuple[str, str]] = {
    "hibp": ("https://haveibeenpwned.com/API/Key", "Commercial subscription required"),
    "epieos": ("https://epieos.com/", "Commercial API key required"),
    "virustotal": ("https://www.virustotal.com/gui/my-apikey", "Free tier (4 req/min) or Enterprise"),
    "urlscan": ("https://urlscan.io/user/profile", "Public search works without key; free key for submissions"),
    "urlhaus": ("https://auth.abuse.ch/", "Free abuse.ch Auth-Key required"),
    "dnsdumpster": ("https://dnsdumpster.com/", "Official API key required"),
    "securitytrails": ("https://securitytrails.com/app/account/credentials", "Free community tier or paid API"),
    "shodan": ("https://account.shodan.io/", "InternetDB works without key; paid/free account key for Host API"),
    "censys_id": ("https://search.censys.io/account/api", "Free Censys account API ID required"),
    "censys_secret": ("https://search.censys.io/account/api", "Free Censys account API Secret required"),
    "greynoise": ("https://viz.greynoise.io/account/api-key", "Community v3 works without key; free key raises quota"),
    "ipinfo": ("https://ipinfo.io/account/token", "Basic IP lookup works without token; free 50k/mo token"),
    "tineye": ("https://services.tineye.com/developers/tineyeapi/overview.html", "Commercial TinEye API key required"),
    "google_lens": ("https://serpapi.com/manage-api-key", "Free 100 searches/mo or paid SerpApi key required"),
}


class OSINTRepository:
    """Data access layer for TRAX GHOST OSINT tables."""

    def __init__(self, db: OSINTDatabase) -> None:
        self.db = db
        self._seed_api_providers()

    @staticmethod
    def _cipher() -> Fernet:
        # Derive symmetric key from machine/process secret or TRAX_GHOST_MASTER_KEY; never hardcoded API secrets
        seed = os.environ.get("TRAX_GHOST_MASTER_KEY") or f"trax-ghost-vault:{os.getcwd()}"
        digest = hashlib.sha256(seed.encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(digest))

    def _seed_api_providers(self) -> None:
        with self.db.session() as s:
            for provider, env_var, rpm, timeout_s in DEFAULT_API_PROVIDERS:
                row = s.get(OSINTAPISetting, provider)
                if row is None:
                    s.add(
                        OSINTAPISetting(
                            provider=provider,
                            env_var_name=env_var,
                            enabled=True,
                            rate_limit_rpm=rpm,
                            timeout_seconds=timeout_s,
                            encrypted_key="",
                            key_hint="",
                            updated_at=_utc_iso(),
                        )
                    )
            s.commit()

    # --- API Settings (never returns plaintext secrets over API) ---
    def set_api_key(
        self,
        provider: str,
        api_key: str | None = None,
        enabled: bool | None = None,
        rate_limit_rpm: int | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        with self.db.session() as s:
            row = s.get(OSINTAPISetting, provider)
            if row is None:
                row = OSINTAPISetting(
                    provider=provider,
                    env_var_name=f"{provider.upper()}_API_KEY",
                    enabled=True,
                    rate_limit_rpm=30,
                    timeout_seconds=10.0,
                )
                s.add(row)
            if api_key is not None:
                cleaned = api_key.strip()
                if cleaned == "":
                    row.encrypted_key = ""
                    row.key_hint = ""
                else:
                    row.encrypted_key = self._cipher().encrypt(cleaned.encode("utf-8")).decode("ascii")
                    row.key_hint = f"...{cleaned[-4:]}" if len(cleaned) >= 4 else "configured"
            if enabled is not None:
                row.enabled = bool(enabled)
            if rate_limit_rpm is not None:
                row.rate_limit_rpm = max(1, int(rate_limit_rpm))
            if timeout_seconds is not None:
                row.timeout_seconds = max(1.0, float(timeout_seconds))
            row.updated_at = _utc_iso()
            s.commit()
            return self._serialize_api_setting(row)

    def resolve_api_key(self, provider: str) -> str:
        with self.db.session() as s:
            row = s.get(OSINTAPISetting, provider)
            if row is not None and not row.enabled:
                return ""
            env_name = row.env_var_name if row else f"{provider.upper()}_API_KEY"
            env_val = os.environ.get(env_name, "").strip()
            if env_val:
                return env_val
            if row and row.encrypted_key:
                try:
                    return self._cipher().decrypt(row.encrypted_key.encode("ascii")).decode("utf-8")
                except InvalidToken:
                    return ""
            return ""

    def list_api_settings(self) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = s.query(OSINTAPISetting).order_by(OSINTAPISetting.provider).all()
            return [self._serialize_api_setting(r) for r in rows]

    @staticmethod
    def _serialize_api_setting(row: OSINTAPISetting) -> dict[str, Any]:
        env_configured = bool(os.environ.get(row.env_var_name, "").strip())
        stored_configured = bool(row.encrypted_key)
        signup_url, tier_note = API_PROVIDER_DOCS.get(row.provider, ("", ""))
        return {
            "provider": row.provider,
            "env_var_name": row.env_var_name,
            "enabled": bool(row.enabled),
            "rate_limit_rpm": int(row.rate_limit_rpm),
            "timeout_seconds": float(row.timeout_seconds),
            "configured": env_configured or stored_configured,
            "source": "environment" if env_configured else ("encrypted_vault" if stored_configured else "none"),
            "key_hint": "env" if env_configured else (row.key_hint or ""),
            "signup_url": signup_url,
            "tier_note": tier_note,
            "updated_at": row.updated_at,
        }

    # --- Engines ---
    def sync_engines(self, availabilities: list[EngineAvailability]) -> None:
        with self.db.session() as s:
            now = _utc_iso()
            for av in availabilities:
                row = s.get(OSINTEngineRecord, av.engine_id)
                if row is None:
                    row = OSINTEngineRecord(engine_id=av.engine_id)
                    s.add(row)
                row.name = av.name
                row.category = av.category
                row.status = av.status.value
                row.installed = av.installed
                row.version = av.version
                row.requires_api_key = av.requires_api_key
                row.api_key_configured = av.api_key_configured
                row.license_name = av.license_name
                row.official_repo = av.official_repo
                row.last_checked_at = now
            s.commit()

    # --- Investigations ---
    def create_investigation(
        self,
        *,
        title: str,
        category: str,
        target: str,
        selected_engines: list[str],
        authorized_scope: str = "authorized",
    ) -> dict[str, Any]:
        with self.db.session() as s:
            inv = OSINTInvestigation(
                title=title,
                category=category,
                target=target,
                authorized_scope=authorized_scope,
                selected_engines_json=json.dumps(selected_engines),
                status="pending",
                progress_pct=0,
                summary="",
                created_at=_utc_iso(),
            )
            s.add(inv)
            s.commit()
            s.refresh(inv)
            return self._serialize_investigation(inv)

    def update_investigation(
        self,
        investigation_id: int,
        *,
        status: str | None = None,
        progress_pct: int | None = None,
        summary: str | None = None,
        started_at: str | None = None,
        completed_at: str | None = None,
    ) -> dict[str, Any] | None:
        with self.db.session() as s:
            inv = s.get(OSINTInvestigation, investigation_id)
            if inv is None:
                return None
            if status is not None:
                inv.status = status
            if progress_pct is not None:
                inv.progress_pct = max(0, min(100, int(progress_pct)))
            if summary is not None:
                inv.summary = summary
            if started_at is not None:
                inv.started_at = started_at
            if completed_at is not None:
                inv.completed_at = completed_at
            s.commit()
            s.refresh(inv)
            return self._serialize_investigation(inv)

    def get_investigation(self, investigation_id: int) -> dict[str, Any] | None:
        with self.db.session() as s:
            inv = s.get(OSINTInvestigation, investigation_id)
            if inv is None:
                return None
            return self._serialize_investigation(inv)

    def list_investigations(
        self, category: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self.db.session() as s:
            q = s.query(OSINTInvestigation)
            if category:
                q = q.filter(OSINTInvestigation.category == category)
            rows = q.order_by(desc(OSINTInvestigation.id)).limit(limit).all()
            return [self._serialize_investigation(r) for r in rows]

    @staticmethod
    def _serialize_investigation(inv: OSINTInvestigation) -> dict[str, Any]:
        return {
            "id": inv.id,
            "title": inv.title,
            "category": inv.category,
            "target": inv.target,
            "authorized_scope": inv.authorized_scope,
            "selected_engines": json.loads(inv.selected_engines_json or "[]"),
            "status": inv.status,
            "progress_pct": inv.progress_pct,
            "summary": inv.summary,
            "created_at": inv.created_at,
            "started_at": inv.started_at,
            "completed_at": inv.completed_at,
        }

    # --- Findings & Sources ---
    def replace_findings(
        self, investigation_id: int, findings: list[NormalizedFinding]
    ) -> list[dict[str, Any]]:
        with self.db.session() as s:
            s.query(OSINTFinding).filter(
                OSINTFinding.investigation_id == investigation_id
            ).delete()
            s.query(OSINTSource).filter(
                OSINTSource.investigation_id == investigation_id
            ).delete()

            saved_rows: list[OSINTFinding] = []
            seen_sources: set[tuple[str, str]] = set()
            for f in findings:
                row = OSINTFinding(
                    investigation_id=investigation_id,
                    engine_name=f.engine_name,
                    finding_category=f.finding_category,
                    finding_title=f.finding_title,
                    public_source_url=f.public_source_url,
                    retrieved_timestamp=f.retrieved_timestamp,
                    verification_status=f.verification_status.value,
                    confidence_level=f.confidence_level.value,
                    confidence_score=float(f.confidence_score),
                    evidence_reference=f.evidence_reference,
                    error_or_limitation=f.error_or_limitation,
                    summary=f.summary,
                    metadata_json=json.dumps(f.metadata, default=str),
                    sources_json=json.dumps(f.sources),
                )
                s.add(row)
                saved_rows.append(row)

                for src_name in (f.sources or [f.engine_name]):
                    src_key = (src_name, f.public_source_url)
                    if src_key not in seen_sources:
                        seen_sources.add(src_key)
                        s.add(
                            OSINTSource(
                                investigation_id=investigation_id,
                                engine_id=src_name,
                                source_name=src_name,
                                source_url=f.public_source_url,
                                retrieved_at=f.retrieved_timestamp,
                            )
                        )
            s.commit()
            return [self._serialize_finding(r) for r in saved_rows]

    def get_findings(self, investigation_id: int) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = (
                s.query(OSINTFinding)
                .filter(OSINTFinding.investigation_id == investigation_id)
                .order_by(OSINTFinding.id)
                .all()
            )
            return [self._serialize_finding(r) for r in rows]

    @staticmethod
    def _serialize_finding(row: OSINTFinding) -> dict[str, Any]:
        return {
            "id": row.id,
            "investigation_id": row.investigation_id,
            "engine_name": row.engine_name,
            "finding_category": row.finding_category,
            "finding_title": row.finding_title,
            "public_source_url": row.public_source_url,
            "retrieved_timestamp": row.retrieved_timestamp,
            "verification_status": row.verification_status,
            "confidence_level": row.confidence_level,
            "confidence_score": row.confidence_score,
            "evidence_reference": row.evidence_reference,
            "error_or_limitation": row.error_or_limitation,
            "summary": row.summary,
            "metadata": json.loads(row.metadata_json or "{}"),
            "sources": json.loads(row.sources_json or "[]"),
        }

    # --- Evidence ---
    def save_evidence(
        self,
        *,
        investigation_id: int | None,
        evidence_ref: str,
        file_name: str,
        file_path: str,
        sha256: str,
        sha512: str,
        metadata: dict[str, Any],
        notes: str = "",
    ) -> dict[str, Any]:
        with self.db.session() as s:
            existing = (
                s.query(OSINTEvidence)
                .filter(OSINTEvidence.evidence_ref == evidence_ref)
                .first()
            )
            if existing is None:
                row = OSINTEvidence(
                    investigation_id=investigation_id,
                    evidence_ref=evidence_ref,
                    file_name=file_name,
                    file_path=file_path,
                    sha256=sha256,
                    sha512=sha512,
                    metadata_json=json.dumps(metadata, default=str),
                    notes=notes,
                    created_at=_utc_iso(),
                )
                s.add(row)
            else:
                row = existing
                row.notes = notes or row.notes
                row.metadata_json = json.dumps(metadata, default=str)
            s.commit()
            s.refresh(row)
            return {
                "id": row.id,
                "investigation_id": row.investigation_id,
                "evidence_ref": row.evidence_ref,
                "file_name": row.file_name,
                "file_path": row.file_path,
                "sha256": row.sha256,
                "sha512": row.sha512,
                "metadata": json.loads(row.metadata_json or "{}"),
                "notes": row.notes,
                "created_at": row.created_at,
            }

    def list_evidence(self, investigation_id: int | None = None) -> list[dict[str, Any]]:
        with self.db.session() as s:
            q = s.query(OSINTEvidence)
            if investigation_id is not None:
                q = q.filter(OSINTEvidence.investigation_id == investigation_id)
            rows = q.order_by(desc(OSINTEvidence.id)).all()
            return [
                {
                    "id": r.id,
                    "investigation_id": r.investigation_id,
                    "evidence_ref": r.evidence_ref,
                    "file_name": r.file_name,
                    "file_path": r.file_path,
                    "sha256": r.sha256,
                    "sha512": r.sha512,
                    "metadata": json.loads(r.metadata_json or "{}"),
                    "notes": r.notes,
                    "created_at": r.created_at,
                }
                for r in rows
            ]

    # --- Reports ---
    def save_report(
        self, *, investigation_id: int, title: str, fmt: str, file_path: str
    ) -> dict[str, Any]:
        with self.db.session() as s:
            row = OSINTReport(
                investigation_id=investigation_id,
                title=title,
                format=fmt.lower(),
                file_path=file_path,
                created_at=_utc_iso(),
            )
            s.add(row)
            s.commit()
            s.refresh(row)
            return {
                "id": row.id,
                "investigation_id": row.investigation_id,
                "title": row.title,
                "format": row.format,
                "file_path": row.file_path,
                "created_at": row.created_at,
            }

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = s.query(OSINTReport).order_by(desc(OSINTReport.id)).limit(limit).all()
            return [
                {
                    "id": r.id,
                    "investigation_id": r.investigation_id,
                    "title": r.title,
                    "format": r.format,
                    "file_path": r.file_path,
                    "created_at": r.created_at,
                }
                for r in rows
            ]

    def get_report(self, report_id: int) -> dict[str, Any] | None:
        with self.db.session() as s:
            r = s.get(OSINTReport, report_id)
            if r is None:
                return None
            return {
                "id": r.id,
                "investigation_id": r.investigation_id,
                "title": r.title,
                "format": r.format,
                "file_path": r.file_path,
                "created_at": r.created_at,
            }

    # --- Execution Logs ---
    def add_log(
        self,
        *,
        investigation_id: int | None,
        engine_id: str,
        level: str,
        message: str,
        duration_ms: float = 0.0,
    ) -> None:
        with self.db.session() as s:
            s.add(
                OSINTExecutionLog(
                    investigation_id=investigation_id,
                    engine_id=engine_id,
                    level=level.upper(),
                    message=message,
                    duration_ms=float(duration_ms),
                    created_at=_utc_iso(),
                )
            )
            s.commit()

    def get_logs(self, investigation_id: int) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = (
                s.query(OSINTExecutionLog)
                .filter(OSINTExecutionLog.investigation_id == investigation_id)
                .order_by(OSINTExecutionLog.id)
                .all()
            )
            return [
                {
                    "id": r.id,
                    "engine_id": r.engine_id,
                    "level": r.level,
                    "message": r.message,
                    "duration_ms": r.duration_ms,
                    "created_at": r.created_at,
                }
                for r in rows
            ]

    # --- Dashboard Aggregates ---
    def get_dashboard_stats(self) -> dict[str, Any]:
        with self.db.session() as s:
            total = s.query(OSINTInvestigation).count()
            completed = (
                s.query(OSINTInvestigation)
                .filter(OSINTInvestigation.status == "completed")
                .count()
            )
            failed = (
                s.query(OSINTInvestigation)
                .filter(OSINTInvestigation.status.in_(["failed", "cancelled"]))
                .count()
            )
            running = (
                s.query(OSINTInvestigation)
                .filter(OSINTInvestigation.status == "running")
                .count()
            )
            engines_total = s.query(OSINTEngineRecord).count()
            engines_ready = (
                s.query(OSINTEngineRecord)
                .filter(OSINTEngineRecord.status == "ready")
                .count()
            )
            engines_missing = (
                s.query(OSINTEngineRecord)
                .filter(OSINTEngineRecord.status == "missing_dependency")
                .count()
            )
            engines_api_needed = (
                s.query(OSINTEngineRecord)
                .filter(OSINTEngineRecord.status == "api_key_required")
                .count()
            )
            reports_count = s.query(OSINTReport).count()

        api_settings = self.list_api_settings()
        configured_apis = sum(1 for a in api_settings if a["configured"] and a["enabled"])
        return {
            "total_investigations": total,
            "completed_investigations": completed,
            "failed_investigations": failed,
            "running_investigations": running,
            "engines_total": engines_total,
            "installed_engines": engines_ready,
            "missing_dependencies": engines_missing,
            "api_key_required_engines": engines_api_needed,
            "configured_apis": configured_apis,
            "total_api_providers": len(api_settings),
            "available_reports": reports_count,
            "recent_investigations": self.list_investigations(limit=8),
            "recent_reports": self.list_reports(limit=8),
        }
