"""Normalized OSINT data models shared across engines, CLI, API, and Web Dashboard."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class VerificationStatus(str, Enum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    POSSIBLE_MATCH = "possible_match"
    NO_RESULT = "no_result"
    SCAN_ERROR = "scan_error"
    RATE_LIMITED = "rate_limited"


class ConfidenceLevel(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class EngineStatus(str, Enum):
    READY = "ready"
    API_KEY_REQUIRED = "api_key_required"
    MISSING_DEPENDENCY = "missing_dependency"
    UNAVAILABLE = "unavailable"


@dataclass
class EngineAvailability:
    engine_id: str
    name: str
    category: str
    status: EngineStatus
    installed: bool
    version: str = ""
    executable_or_package: str = ""
    requires_api_key: bool = False
    api_key_configured: bool = False
    api_key_env_vars: list[str] = field(default_factory=list)
    missing_dependencies: list[str] = field(default_factory=list)
    install_instructions: str = ""
    license_name: str = ""
    official_repo: str = ""
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["status"] = self.status.value
        return payload


@dataclass
class NormalizedFinding:
    investigation_id: int | None
    engine_name: str
    finding_category: str
    finding_title: str
    public_source_url: str = ""
    retrieved_timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    confidence_level: ConfidenceLevel = ConfidenceLevel.MEDIUM
    confidence_score: float = 0.5
    evidence_reference: str = ""
    error_or_limitation: str = ""
    summary: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["verification_status"] = (
            self.verification_status.value
            if isinstance(self.verification_status, VerificationStatus)
            else str(self.verification_status)
        )
        payload["confidence_level"] = (
            self.confidence_level.value
            if isinstance(self.confidence_level, ConfidenceLevel)
            else str(self.confidence_level)
        )
        if self.engine_name not in payload["sources"]:
            payload["sources"].append(self.engine_name)
        return payload


@dataclass
class EngineExecutionResult:
    engine_id: str
    engine_name: str
    category: str
    target: str
    status: str  # completed, unavailable, api_key_required, error, rate_limited, cancelled
    findings: list[NormalizedFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    duration_ms: float = 0.0
    raw_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine_id": self.engine_id,
            "engine_name": self.engine_name,
            "category": self.category,
            "target": self.target,
            "status": self.status,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
            "warnings": self.warnings,
            "duration_ms": self.duration_ms,
            "raw_count": self.raw_count,
        }
