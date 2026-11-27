"""Versioned SQLite schema migration runner."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Callable

from ghost.database.schema import INITIAL_TABLES_SQL


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _migration_v1(conn: sqlite3.Connection) -> None:
    conn.executescript(INITIAL_TABLES_SQL)


def _migration_v2(conn: sqlite3.Connection) -> None:
    # Add optional notes column to targets and severity_summary to scan_history if missing
    cols_targets = {
        row[1] for row in conn.execute("PRAGMA table_info(targets)").fetchall()
    }
    if "notes" not in cols_targets:
        conn.execute("ALTER TABLE targets ADD COLUMN notes TEXT DEFAULT ''")

    cols_history = {
        row[1] for row in conn.execute("PRAGMA table_info(scan_history)").fetchall()
    }
    if "offline_mode" not in cols_history:
        conn.execute(
            "ALTER TABLE scan_history ADD COLUMN offline_mode INTEGER NOT NULL DEFAULT 0"
        )


MIGRATIONS: list[tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (1, "initial_schema", _migration_v1),
    (2, "add_target_notes_and_offline_flag", _migration_v2),
]


def run_migrations(conn: sqlite3.Connection) -> list[int]:
    """Apply pending schema migrations inside transactions. Returns applied versions."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    existing = {
        row[0]
        for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
    }
    applied_now: list[int] = []
    for version, name, fn in MIGRATIONS:
        if version in existing:
            continue
        with conn:
            fn(conn)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (version, name, _utc_now()),
            )
        applied_now.append(version)
    return applied_now
