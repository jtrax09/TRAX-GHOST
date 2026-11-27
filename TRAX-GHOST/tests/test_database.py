"""Tests for SQLite schema, migrations, CRUD, backup, restore, and integrity checks."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from ghost.core.models import Finding, ModuleResult, Severity
from ghost.database.db import DatabaseManager


def test_sqlite_tables_migrations_and_integrity(tmp_path: Path) -> None:
    db_path = tmp_path / "ghost.db"
    db = DatabaseManager(db_path)

    integrity = db.check_integrity()
    assert integrity["ok"] is True
    assert integrity["schema_version"] == 2
    expected_tables = {
        "schema_migrations",
        "scan_history",
        "scan_results",
        "targets",
        "settings",
        "activity_logs",
        "plugins",
        "reports",
        "integrations",
    }
    assert expected_tables.issubset(set(integrity["table_counts"].keys()))


def test_sqlite_crud_backup_and_restore(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "main.db")
    res = ModuleResult(
        module_id="dns",
        module_name="DNS INTELLIGENCE",
        target="example.com",
        summary="Test DNS record",
        data={"records": {"A": ["93.184.216.34"]}},
        findings=[Finding(title="Sample", severity=Severity.INFO, description="ok")],
        recommendations=["Keep DNSSEC enabled"],
    )
    scan_id = db.save_scan_result(res, target_type="domain")
    assert scan_id > 0

    backup_file = tmp_path / "backup.db"
    db.backup(backup_file)
    assert backup_file.exists()

    # Delete record, then restore from backup
    assert db.delete_scan(scan_id) is True
    assert db.get_scan(scan_id) is None

    db.restore(backup_file)
    restored = db.get_scan(scan_id)
    assert restored is not None
    assert restored["target"] == "example.com"
    assert restored["result"]["data"]["records"]["A"] == ["93.184.216.34"]


def test_sqlite_restore_rejects_corrupt_file(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "main.db")
    bad = tmp_path / "corrupt.db"
    bad.write_text("not a sqlite file", encoding="utf-8")
    with pytest.raises((sqlite3.DatabaseError, ValueError)):
        db.restore(bad)
