"""Combined OSINT Investigation Orchestrator (15-step workflow with cancellation & progress)."""

from __future__ import annotations

import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

from ghost.core.config import ConfigManager
from ghost.core.validators import (
    ValidationError,
    validate_domain,
    validate_existing_file,
    validate_ip,
    validate_url,
)
from ghost.osint.db.repository import OSINTRepository
from ghost.osint.engine_manager import EngineManager
from ghost.osint.engines.email_intel import HIBPEngine, validate_email_address
from ghost.osint.models import (
    ConfidenceLevel,
    EngineExecutionResult,
    NormalizedFinding,
    VerificationStatus,
)
from ghost.osint.normalizer import normalize_and_deduplicate


USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}$")

ProgressCallback = Callable[[dict[str, Any]], None]


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_osint_target(category: str, target: str) -> str:
    cat = category.lower().strip()
    val = target.strip()
    if not val:
        raise ValidationError("Target cannot be empty.")
    if cat == "username":
        if not USERNAME_RE.match(val):
            raise ValidationError(
                f"Invalid username {target!r}. Use 2-64 alphanumeric/._- characters."
            )
        return val
    if cat in {"domain", "dns"}:
        return validate_domain(val)
    if cat == "email":
        email_addr, _ = validate_email_address(val)
        return email_addr
    if cat in {"website", "url"}:
        return validate_url(val) if "://" in val or "/" in val else validate_domain(val)
    if cat in {"ip", "network"}:
        return str(validate_ip(val))
    if cat in {"image", "evidence"}:
        if val.startswith(("http://", "https://")):
            return validate_url(val)
        return str(validate_existing_file(val))
    if cat == "link":
        return val
    raise ValidationError(f"Unsupported OSINT category: {category!r}")


class InvestigationOrchestrator:
    """Runs single or multi-engine OSINT investigations with cancellation & normalization."""

    def __init__(
        self,
        config: ConfigManager,
        repo: OSINTRepository,
        engine_manager: EngineManager,
    ) -> None:
        self.config = config
        self.repo = repo
        self.engine_manager = engine_manager
        self._cancel_events: dict[int, threading.Event] = {}
        self._lock = threading.Lock()

    def get_cancel_event(self, investigation_id: int) -> threading.Event:
        with self._lock:
            ev = self._cancel_events.get(investigation_id)
            if ev is None:
                ev = threading.Event()
                self._cancel_events[investigation_id] = ev
            return ev

    def cancel(self, investigation_id: int) -> bool:
        ev = self.get_cancel_event(investigation_id)
        ev.set()
        inv = self.repo.get_investigation(investigation_id)
        if inv and inv["status"] in {"pending", "running"}:
            self.repo.update_investigation(
                investigation_id,
                status="cancelled",
                completed_at=_utc_iso(),
                summary="Investigation cancelled by operator.",
            )
            self.repo.add_log(
                investigation_id=investigation_id,
                engine_id="orchestrator",
                level="WARNING",
                message="Cancellation requested by operator.",
            )
            return True
        return False

    def create_and_validate(
        self,
        *,
        category: str,
        target: str,
        engine_ids: list[str] | None = None,
        title: str = "",
        authorized_scope: str = "authorized",
    ) -> dict[str, Any]:
        clean_cat = category.lower().strip()
        clean_target = validate_osint_target(clean_cat, target)
        compatible = self.engine_manager.compatible_engines(clean_cat)
        compat_ids = [e.engine_id for e in compatible]
        selected = engine_ids if engine_ids else compat_ids
        valid_selected = [eid for eid in selected if self.engine_manager.get(eid) is not None]
        if not valid_selected:
            raise ValidationError(f"No valid engines selected for category {clean_cat!r}.")

        inv_title = title.strip() or f"{clean_cat.upper()} OSINT — {clean_target}"
        return self.repo.create_investigation(
            title=inv_title,
            category=clean_cat,
            target=clean_target,
            selected_engines=valid_selected,
            authorized_scope=authorized_scope,
        )

    def run_investigation(
        self,
        investigation_id: int,
        *,
        on_progress: ProgressCallback | None = None,
        timeout_per_engine: float = 30.0,
    ) -> dict[str, Any]:
        inv = self.repo.get_investigation(investigation_id)
        if inv is None:
            raise ValidationError(f"Investigation #{investigation_id} not found.")

        cancel_ev = self.get_cancel_event(investigation_id)
        cancel_ev.clear()

        self.repo.update_investigation(
            investigation_id,
            status="running",
            progress_pct=5,
            started_at=_utc_iso(),
        )
        self.engine_manager.check_all(sync_db=True)

        selected: list[str] = inv["selected_engines"]
        total_steps = max(1, len(selected))
        raw_findings: list[NormalizedFinding] = []
        engine_summaries: list[dict[str, Any]] = []

        if inv["category"] == "email":
            _, domain = validate_email_address(inv["target"])
            raw_findings.extend(HIBPEngine.analyze_domain_security(domain))

        def _emit(pct: int, msg: str, status: str = "running", engine_id: str = "") -> None:
            self.repo.update_investigation(investigation_id, progress_pct=pct)
            if on_progress:
                try:
                    on_progress(
                        {
                            "investigation_id": investigation_id,
                            "status": status,
                            "progress_pct": pct,
                            "engine_id": engine_id,
                            "message": msg,
                            "timestamp": _utc_iso(),
                        }
                    )
                except Exception:
                    pass

        for idx, eid in enumerate(selected, 1):
            if cancel_ev.is_set():
                self.repo.update_investigation(
                    investigation_id,
                    status="cancelled",
                    completed_at=_utc_iso(),
                    summary="Investigation cancelled mid-execution.",
                )
                _emit(int(((idx - 1) / total_steps) * 100), "Investigation cancelled.", status="cancelled", engine_id=eid)
                return self.repo.get_investigation(investigation_id) or inv

            eng = self.engine_manager.get(eid)
            if eng is None:
                continue

            pct_start = int(((idx - 1) / total_steps) * 90) + 5
            _emit(pct_start, f"Running {eng.name} ({idx}/{total_steps})...", engine_id=eid)
            t_eng = time.perf_counter()
            try:
                res: EngineExecutionResult = eng.execute(
                    inv["target"],
                    timeout=timeout_per_engine,
                    options={"investigation_id": investigation_id},
                )
            except Exception as exc:
                res = EngineExecutionResult(
                    engine_id=eid,
                    engine_name=eng.name,
                    category=inv["category"],
                    target=inv["target"],
                    status="error",
                    errors=[str(exc)],
                    findings=[
                        NormalizedFinding(
                            investigation_id=investigation_id,
                            engine_name=eng.name,
                            finding_category=inv["category"],
                            finding_title=f"{eng.name} execution error",
                            verification_status=VerificationStatus.SCAN_ERROR,
                            confidence_level=ConfidenceLevel.NONE,
                            confidence_score=0.0,
                            error_or_limitation=str(exc),
                        )
                    ],
                    duration_ms=round((time.perf_counter() - t_eng) * 1000, 2),
                )

            raw_findings.extend(res.findings)
            engine_summaries.append(
                {
                    "engine_id": eid,
                    "status": res.status,
                    "findings_count": len(res.findings),
                    "duration_ms": res.duration_ms,
                }
            )
            self.repo.add_log(
                investigation_id=investigation_id,
                engine_id=eid,
                level="INFO" if res.status == "completed" else "WARNING",
                message=f"{eng.name} finished with status={res.status} ({len(res.findings)} finding(s))",
                duration_ms=res.duration_ms,
            )

        normalized, norm_stats = normalize_and_deduplicate(
            raw_findings, investigation_id=investigation_id
        )
        saved_findings = self.repo.replace_findings(investigation_id, normalized)

        summary = (
            f"Completed {len(selected)} engine(s): {norm_stats['normalized_count']} normalized finding(s) "
            f"({norm_stats['duplicates_merged']} duplicate(s) merged, "
            f"{norm_stats['false_positives_filtered']} false positive(s) filtered)."
        )
        self.repo.update_investigation(
            investigation_id,
            status="completed",
            progress_pct=100,
            summary=summary,
            completed_at=_utc_iso(),
        )
        _emit(100, summary, status="completed")

        updated = self.repo.get_investigation(investigation_id) or inv
        updated["findings"] = saved_findings
        updated["normalization_stats"] = norm_stats
        updated["engine_summaries"] = engine_summaries
        return updated
