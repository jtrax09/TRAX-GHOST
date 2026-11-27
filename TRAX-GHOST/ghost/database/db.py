"""SQLite DatabaseManager with CRUD, migrations, backup, restore, and integrity checks."""

from __future__ import annotations

import json
import shutil
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from ghost.core.models import ModuleResult
from ghost.database.migrations import run_migrations


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class DatabaseManager:
    """Thread-safe SQLite manager for TRAX GHOST."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> list[int]:
        with self.connect() as conn:
            applied = run_migrations(conn)
            self._seed_default_integrations(conn)
            return applied

    def _seed_default_integrations(self, conn: sqlite3.Connection) -> None:
        defaults = [
            ("ip_geolocation", 1, "https://ipwho.is/", 6.0, 30),
            ("url_reputation", 1, "https://urlhaus-api.abuse.ch/v1/url/", 6.0, 20),
            ("update_checker", 1, "https://api.github.com/repos/trax-technologies/trax-ghost/releases/latest", 6.0, 10),
        ]
        now = _utc_now()
        for name, enabled, endpoint, timeout_s, rpm in defaults:
            conn.execute(
                """
                INSERT OR IGNORE INTO integrations
                (name, enabled, endpoint, timeout_seconds, rate_limit_rpm, last_status, updated_at)
                VALUES (?, ?, ?, ?, ?, 'configured', ?)
                """,
                (name, enabled, endpoint, timeout_s, rpm, now),
            )

    def get_schema_version(self) -> int:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT MAX(version) AS v FROM schema_migrations"
            ).fetchone()
            return int(row["v"] or 0) if row else 0

    def check_integrity(self) -> dict[str, Any]:
        with self.connect() as conn:
            integrity = [
                r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()
            ]
            fk_issues = [
                dict(r) for r in conn.execute("PRAGMA foreign_key_check").fetchall()
            ]
            table_counts: dict[str, int] = {}
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            ]
            for tbl in tables:
                # tbl comes directly from sqlite_master
                cnt = conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0]
                table_counts[tbl] = int(cnt)
        return {
            "ok": integrity == ["ok"] and len(fk_issues) == 0,
            "integrity_check": integrity,
            "foreign_key_issues": fk_issues,
            "schema_version": self.get_schema_version(),
            "table_counts": table_counts,
        }

    # --- Targets CRUD ---
    def upsert_target(
        self,
        target_value: str,
        target_type: str,
        label: str = "",
        authorized_scope: str = "authorized",
        notes: str = "",
    ) -> int:
        now = _utc_now()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO targets (target_value, target_type, label, authorized_scope, created_at, last_scanned_at, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(target_value) DO UPDATE SET
                    last_scanned_at = excluded.last_scanned_at,
                    target_type = excluded.target_type
                """,
                (target_value, target_type, label, authorized_scope, now, now, notes),
            )
            row = conn.execute(
                "SELECT id FROM targets WHERE target_value = ?",
                (target_value,),
            ).fetchone()
            return int(row["id"])

    def list_targets(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM targets ORDER BY last_scanned_at DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Scan History & Results CRUD ---
    def save_scan_result(
        self,
        result: ModuleResult,
        target_type: str = "generic",
        offline_mode: bool = False,
    ) -> int:
        now = result.timestamp or _utc_now()
        if result.target:
            self.upsert_target(result.target, target_type)

        with self.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scan_history
                (module_id, module_name, target, status, summary, findings_count, duration_ms, created_at, offline_mode)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.module_id,
                    result.module_name,
                    result.target,
                    result.status,
                    result.summary,
                    len(result.findings),
                    result.duration_ms,
                    now,
                    1 if offline_mode else 0,
                ),
            )
            scan_id = int(cursor.lastrowid)
            conn.execute(
                """
                INSERT INTO scan_results
                (scan_id, result_json, findings_json, recommendations_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    json.dumps(result.to_dict()),
                    json.dumps([f.to_dict() for f in result.findings]),
                    json.dumps(result.recommendations),
                    now,
                ),
            )
        result.scan_id = scan_id
        return scan_id

    def list_scans(
        self,
        module_id: str | None = None,
        search: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if module_id:
            clauses.append("module_id = ?")
            params.append(module_id)
        if search:
            clauses.append("(target LIKE ? OR summary LIKE ? OR module_name LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM scan_history {where} ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT h.*, r.result_json, r.findings_json, r.recommendations_json
                FROM scan_history h
                LEFT JOIN scan_results r ON h.id = r.scan_id
                WHERE h.id = ?
                """,
                (scan_id,),
            ).fetchone()
            if not row:
                return None
            record = dict(row)
            if record.get("result_json"):
                record["result"] = json.loads(record["result_json"])
            return record

    def delete_scan(self, scan_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM scan_history WHERE id = ?", (scan_id,))
            return cur.rowcount > 0

    # --- Settings CRUD ---
    def set_setting(self, key: str, value: Any) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO settings (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at
                """,
                (key, json.dumps(value), _utc_now()),
            )

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT value_json FROM settings WHERE key = ?",
                (key,),
            ).fetchone()
            if not row:
                return default
            return json.loads(row["value_json"])

    def list_settings(self) -> dict[str, Any]:
        with self.connect() as conn:
            rows = conn.execute("SELECT key, value_json FROM settings ORDER BY key").fetchall()
            return {r["key"]: json.loads(r["value_json"]) for r in rows}

    # --- Activity Logs ---
    def log_activity(
        self, level: str, module_id: str, message: str, details: str = ""
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO activity_logs (level, module_id, message, details, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (level.upper(), module_id, message, details, _utc_now()),
            )
            return int(cur.lastrowid)

    def list_activity_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM activity_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Plugins ---
    def upsert_plugin(self, plugin_data: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO plugins
                (plugin_id, name, version, author, description, entry_point, permissions_json, approved, enabled, install_path, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    name = excluded.name,
                    version = excluded.version,
                    author = excluded.author,
                    description = excluded.description,
                    entry_point = excluded.entry_point,
                    permissions_json = excluded.permissions_json,
                    install_path = excluded.install_path,
                    updated_at = excluded.updated_at
                """,
                (
                    plugin_data["plugin_id"],
                    plugin_data["name"],
                    plugin_data["version"],
                    plugin_data["author"],
                    plugin_data["description"],
                    plugin_data["entry_point"],
                    json.dumps(plugin_data.get("permissions", [])),
                    1 if plugin_data.get("approved") else 0,
                    1 if plugin_data.get("enabled") else 0,
                    plugin_data.get("path", ""),
                    _utc_now(),
                ),
            )

    def set_plugin_state(
        self, plugin_id: str, approved: bool | None = None, enabled: bool | None = None
    ) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT approved, enabled FROM plugins WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
            if not row:
                return False
            new_approved = int(approved) if approved is not None else row["approved"]
            new_enabled = int(enabled) if enabled is not None else row["enabled"]
            if new_enabled and not new_approved:
                raise ValueError("Plugin must be explicitly approved before enabling.")
            conn.execute(
                "UPDATE plugins SET approved = ?, enabled = ?, updated_at = ? WHERE plugin_id = ?",
                (new_approved, new_enabled, _utc_now(), plugin_id),
            )
            return True

    def get_plugin(self, plugin_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM plugins WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
            return dict(row) if row else None

    def list_plugins(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM plugins ORDER BY plugin_id").fetchall()
            return [dict(r) for r in rows]

    # --- Reports ---
    def save_report_record(
        self,
        title: str,
        fmt: str,
        file_path: str,
        scan_id: int | None = None,
        authorized_scope: str = "",
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO reports (scan_id, title, format, file_path, authorized_scope, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (scan_id, title, fmt.lower(), file_path, authorized_scope, _utc_now()),
            )
            return int(cur.lastrowid)

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM reports ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Integrations ---
    def list_integrations(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM integrations ORDER BY name").fetchall()
            return [dict(r) for r in rows]

    def update_integration_status(self, name: str, status: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE integrations SET last_status = ?, updated_at = ? WHERE name = ?",
                (status, _utc_now(), name),
            )

    # --- Backup & Restore ---
    def backup(self, destination: Path | str) -> Path:
        dest = Path(destination)
        dest.parent.mkdir(parents=True, exist_ok=True)
        src_conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        dst_conn = sqlite3.connect(str(dest), timeout=15.0)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        return dest

    def restore(self, source: Path | str) -> None:
        src = Path(source)
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"Backup file not found: {src}")
        # Verify backup integrity before overwriting active DB
        test_conn = sqlite3.connect(str(src), timeout=10.0)
        try:
            check = test_conn.execute("PRAGMA integrity_check").fetchall()
            if [r[0] for r in check] != ["ok"]:
                raise ValueError(f"Backup file failed integrity check: {check}")
        finally:
            test_conn.close()

        tmp_target = self.db_path.with_suffix(".restore.tmp")
        shutil.copy2(src, tmp_target)
        tmp_target.replace(self.db_path)
        self.initialize()
