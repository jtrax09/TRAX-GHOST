"""Create OSINT tables preserving existing TRAX GHOST tables.

Revision ID: 001_osint_tables
Revises:
Create Date: 2026-11-24
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "001_osint_tables"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing = set(inspector.get_table_names())

    if "osint_investigations" not in existing:
        op.create_table(
            "osint_investigations",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("title", sa.String(255), nullable=False),
            sa.Column("category", sa.String(64), nullable=False),
            sa.Column("target", sa.String(512), nullable=False),
            sa.Column("authorized_scope", sa.String(255), nullable=False),
            sa.Column("selected_engines_json", sa.Text(), nullable=False),
            sa.Column("status", sa.String(32), nullable=False),
            sa.Column("progress_pct", sa.Integer(), nullable=False),
            sa.Column("summary", sa.Text(), nullable=False),
            sa.Column("created_at", sa.String(64), nullable=False),
            sa.Column("started_at", sa.String(64), nullable=True),
            sa.Column("completed_at", sa.String(64), nullable=True),
        )
        op.create_index("ix_osint_investigations_category", "osint_investigations", ["category"])
        op.create_index("ix_osint_investigations_status", "osint_investigations", ["status"])

    if "osint_engines" not in existing:
        op.create_table(
            "osint_engines",
            sa.Column("engine_id", sa.String(64), primary_key=True),
            sa.Column("name", sa.String(128), nullable=False),
            sa.Column("category", sa.String(64), nullable=False),
            sa.Column("status", sa.String(32), nullable=False),
            sa.Column("installed", sa.Boolean(), nullable=False),
            sa.Column("version", sa.String(128), nullable=False),
            sa.Column("requires_api_key", sa.Boolean(), nullable=False),
            sa.Column("api_key_configured", sa.Boolean(), nullable=False),
            sa.Column("license_name", sa.String(64), nullable=False),
            sa.Column("official_repo", sa.String(255), nullable=False),
            sa.Column("last_checked_at", sa.String(64), nullable=False),
        )

    if "osint_findings" not in existing:
        op.create_table(
            "osint_findings",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("investigation_id", sa.Integer(), sa.ForeignKey("osint_investigations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("engine_name", sa.String(128), nullable=False),
            sa.Column("finding_category", sa.String(64), nullable=False),
            sa.Column("finding_title", sa.String(512), nullable=False),
            sa.Column("public_source_url", sa.String(1024), nullable=False),
            sa.Column("retrieved_timestamp", sa.String(64), nullable=False),
            sa.Column("verification_status", sa.String(32), nullable=False),
            sa.Column("confidence_level", sa.String(16), nullable=False),
            sa.Column("confidence_score", sa.Float(), nullable=False),
            sa.Column("evidence_reference", sa.String(512), nullable=False),
            sa.Column("error_or_limitation", sa.Text(), nullable=False),
            sa.Column("summary", sa.Text(), nullable=False),
            sa.Column("metadata_json", sa.Text(), nullable=False),
            sa.Column("sources_json", sa.Text(), nullable=False),
        )
        op.create_index("ix_osint_findings_investigation_id", "osint_findings", ["investigation_id"])

    if "osint_sources" not in existing:
        op.create_table(
            "osint_sources",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("investigation_id", sa.Integer(), sa.ForeignKey("osint_investigations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("engine_id", sa.String(64), nullable=False),
            sa.Column("source_name", sa.String(128), nullable=False),
            sa.Column("source_url", sa.String(1024), nullable=False),
            sa.Column("retrieved_at", sa.String(64), nullable=False),
        )

    if "osint_evidence" not in existing:
        op.create_table(
            "osint_evidence",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("investigation_id", sa.Integer(), sa.ForeignKey("osint_investigations.id", ondelete="CASCADE"), nullable=True),
            sa.Column("evidence_ref", sa.String(128), nullable=False, unique=True),
            sa.Column("file_name", sa.String(255), nullable=False),
            sa.Column("file_path", sa.String(1024), nullable=False),
            sa.Column("sha256", sa.String(64), nullable=False),
            sa.Column("sha512", sa.String(128), nullable=False),
            sa.Column("metadata_json", sa.Text(), nullable=False),
            sa.Column("notes", sa.Text(), nullable=False),
            sa.Column("created_at", sa.String(64), nullable=False),
        )

    if "osint_reports" not in existing:
        op.create_table(
            "osint_reports",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("investigation_id", sa.Integer(), sa.ForeignKey("osint_investigations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("title", sa.String(255), nullable=False),
            sa.Column("format", sa.String(16), nullable=False),
            sa.Column("file_path", sa.String(1024), nullable=False),
            sa.Column("created_at", sa.String(64), nullable=False),
        )

    if "osint_api_settings" not in existing:
        op.create_table(
            "osint_api_settings",
            sa.Column("provider", sa.String(64), primary_key=True),
            sa.Column("env_var_name", sa.String(64), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("rate_limit_rpm", sa.Integer(), nullable=False),
            sa.Column("timeout_seconds", sa.Float(), nullable=False),
            sa.Column("encrypted_key", sa.Text(), nullable=False),
            sa.Column("key_hint", sa.String(32), nullable=False),
            sa.Column("updated_at", sa.String(64), nullable=False),
        )

    if "osint_execution_logs" not in existing:
        op.create_table(
            "osint_execution_logs",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("investigation_id", sa.Integer(), sa.ForeignKey("osint_investigations.id", ondelete="CASCADE"), nullable=True),
            sa.Column("engine_id", sa.String(64), nullable=False),
            sa.Column("level", sa.String(16), nullable=False),
            sa.Column("message", sa.Text(), nullable=False),
            sa.Column("duration_ms", sa.Float(), nullable=False),
            sa.Column("created_at", sa.String(64), nullable=False),
        )


def downgrade() -> None:
    for tbl in (
        "osint_execution_logs",
        "osint_api_settings",
        "osint_reports",
        "osint_evidence",
        "osint_sources",
        "osint_findings",
        "osint_engines",
        "osint_investigations",
    ):
        op.drop_table(tbl)
