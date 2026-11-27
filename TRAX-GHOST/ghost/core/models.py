"""Typed domain models for TRAX GHOST assessments, findings, and plugins."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class Finding:
    title: str
    severity: Severity
    description: str
    evidence: str = ""
    recommendation: str = ""
    source: str = "local"

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "severity": self.severity.value if isinstance(self.severity, Severity) else str(self.severity),
            "description": self.description,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "source": self.source,
        }


@dataclass
class ModuleResult:
    module_id: str
    module_name: str
    target: str
    status: str = "completed"
    summary: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    online_sources_used: list[str] = field(default_factory=list)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    duration_ms: float = 0.0
    scan_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["findings"] = [f.to_dict() for f in self.findings]
        return payload


@dataclass
class PluginMetadata:
    plugin_id: str
    name: str
    version: str
    description: str
    author: str
    min_app_version: str
    entry_point: str
    permissions: list[str] = field(default_factory=list)
    enabled: bool = False
    approved: bool = False
    path: str = ""
    compatible: bool = True
    validation_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
