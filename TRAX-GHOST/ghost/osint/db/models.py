"""SQLAlchemy ORM models for TRAX GHOST OSINT tables."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class OSINTInvestigation(Base):
    __tablename__ = "osint_investigations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    title = Column(String(255), nullable=False)
    category = Column(String(64), nullable=False, index=True)
    target = Column(String(512), nullable=False, index=True)
    authorized_scope = Column(String(255), nullable=False, default="authorized")
    selected_engines_json = Column(Text, nullable=False, default="[]")
    status = Column(String(32), nullable=False, default="pending", index=True)
    progress_pct = Column(Integer, nullable=False, default=0)
    summary = Column(Text, nullable=False, default="")
    created_at = Column(String(64), nullable=False, default=_utc_iso)
    started_at = Column(String(64), nullable=True)
    completed_at = Column(String(64), nullable=True)

    findings = relationship("OSINTFinding", back_populates="investigation", cascade="all, delete-orphan")
    sources = relationship("OSINTSource", back_populates="investigation", cascade="all, delete-orphan")
    evidence_items = relationship("OSINTEvidence", back_populates="investigation", cascade="all, delete-orphan")
    reports = relationship("OSINTReport", back_populates="investigation", cascade="all, delete-orphan")
    logs = relationship("OSINTExecutionLog", back_populates="investigation", cascade="all, delete-orphan")


class OSINTEngineRecord(Base):
    __tablename__ = "osint_engines"

    engine_id = Column(String(64), primary_key=True)
    name = Column(String(128), nullable=False)
    category = Column(String(64), nullable=False, index=True)
    status = Column(String(32), nullable=False)
    installed = Column(Boolean, nullable=False, default=False)
    version = Column(String(128), nullable=False, default="")
    requires_api_key = Column(Boolean, nullable=False, default=False)
    api_key_configured = Column(Boolean, nullable=False, default=False)
    license_name = Column(String(64), nullable=False, default="")
    official_repo = Column(String(255), nullable=False, default="")
    last_checked_at = Column(String(64), nullable=False, default=_utc_iso)


class OSINTFinding(Base):
    __tablename__ = "osint_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    investigation_id = Column(
        Integer, ForeignKey("osint_investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    engine_name = Column(String(128), nullable=False)
    finding_category = Column(String(64), nullable=False, index=True)
    finding_title = Column(String(512), nullable=False)
    public_source_url = Column(String(1024), nullable=False, default="")
    retrieved_timestamp = Column(String(64), nullable=False, default=_utc_iso)
    verification_status = Column(String(32), nullable=False, default="unverified")
    confidence_level = Column(String(16), nullable=False, default="medium")
    confidence_score = Column(Float, nullable=False, default=0.5)
    evidence_reference = Column(String(512), nullable=False, default="")
    error_or_limitation = Column(Text, nullable=False, default="")
    summary = Column(Text, nullable=False, default="")
    metadata_json = Column(Text, nullable=False, default="{}")
    sources_json = Column(Text, nullable=False, default="[]")

    investigation = relationship("OSINTInvestigation", back_populates="findings")


class OSINTSource(Base):
    __tablename__ = "osint_sources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    investigation_id = Column(
        Integer, ForeignKey("osint_investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    engine_id = Column(String(64), nullable=False)
    source_name = Column(String(128), nullable=False)
    source_url = Column(String(1024), nullable=False, default="")
    retrieved_at = Column(String(64), nullable=False, default=_utc_iso)

    investigation = relationship("OSINTInvestigation", back_populates="sources")


class OSINTEvidence(Base):
    __tablename__ = "osint_evidence"

    id = Column(Integer, primary_key=True, autoincrement=True)
    investigation_id = Column(
        Integer, ForeignKey("osint_investigations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    evidence_ref = Column(String(128), nullable=False, unique=True)
    file_name = Column(String(255), nullable=False)
    file_path = Column(String(1024), nullable=False)
    sha256 = Column(String(64), nullable=False)
    sha512 = Column(String(128), nullable=False)
    metadata_json = Column(Text, nullable=False, default="{}")
    notes = Column(Text, nullable=False, default="")
    created_at = Column(String(64), nullable=False, default=_utc_iso)

    investigation = relationship("OSINTInvestigation", back_populates="evidence_items")


class OSINTReport(Base):
    __tablename__ = "osint_reports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    investigation_id = Column(
        Integer, ForeignKey("osint_investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title = Column(String(255), nullable=False)
    format = Column(String(16), nullable=False)
    file_path = Column(String(1024), nullable=False)
    created_at = Column(String(64), nullable=False, default=_utc_iso)

    investigation = relationship("OSINTInvestigation", back_populates="reports")


class OSINTAPISetting(Base):
    __tablename__ = "osint_api_settings"

    provider = Column(String(64), primary_key=True)
    env_var_name = Column(String(64), nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    rate_limit_rpm = Column(Integer, nullable=False, default=30)
    timeout_seconds = Column(Float, nullable=False, default=10.0)
    encrypted_key = Column(Text, nullable=False, default="")
    key_hint = Column(String(32), nullable=False, default="")
    updated_at = Column(String(64), nullable=False, default=_utc_iso)


class OSINTExecutionLog(Base):
    __tablename__ = "osint_execution_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    investigation_id = Column(
        Integer, ForeignKey("osint_investigations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    engine_id = Column(String(64), nullable=False)
    level = Column(String(16), nullable=False, default="INFO")
    message = Column(Text, nullable=False)
    duration_ms = Column(Float, nullable=False, default=0.0)
    created_at = Column(String(64), nullable=False, default=_utc_iso)

    investigation = relationship("OSINTInvestigation", back_populates="logs")
