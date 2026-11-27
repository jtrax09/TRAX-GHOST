"""SQLite schema definitions for TRAX GHOST."""

from __future__ import annotations

SCHEMA_VERSION = 2

INITIAL_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_value TEXT NOT NULL UNIQUE,
    target_type TEXT NOT NULL,
    label TEXT DEFAULT '',
    authorized_scope TEXT DEFAULT 'authorized',
    created_at TEXT NOT NULL,
    last_scanned_at TEXT
);

CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module_id TEXT NOT NULL,
    module_name TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT DEFAULT '',
    findings_count INTEGER DEFAULT 0,
    duration_ms REAL DEFAULT 0.0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    recommendations_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_history(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    level TEXT NOT NULL,
    module_id TEXT NOT NULL,
    message TEXT NOT NULL,
    details TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plugins (
    plugin_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    author TEXT NOT NULL,
    description TEXT NOT NULL,
    entry_point TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 0,
    install_path TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    title TEXT NOT NULL,
    format TEXT NOT NULL,
    file_path TEXT NOT NULL,
    authorized_scope TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_history(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS integrations (
    name TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    endpoint TEXT NOT NULL,
    timeout_seconds REAL NOT NULL DEFAULT 8.0,
    rate_limit_rpm INTEGER NOT NULL DEFAULT 30,
    last_status TEXT DEFAULT 'untested',
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_history_module ON scan_history(module_id);
CREATE INDEX IF NOT EXISTS idx_scan_history_target ON scan_history(target);
CREATE INDEX IF NOT EXISTS idx_activity_logs_module ON activity_logs(module_id);
"""
