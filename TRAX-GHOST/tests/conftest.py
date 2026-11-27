"""Shared pytest fixtures for TRAX GHOST."""

from __future__ import annotations

import http.server
import sys
import threading
from pathlib import Path
from typing import Iterator

import pytest

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from ghost.core.bootstrap import AppContext


@pytest.fixture()
def isolated_ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppContext:
    db_file = tmp_path / "test_ghost.db"
    reports_dir = tmp_path / "reports"
    monkeypatch.setenv("TRAX_GHOST_DB_PATH", str(db_file))
    monkeypatch.setenv("TRAX_GHOST_REPORTS_DIR", str(reports_dir))
    # Copy config & plugins reference by pointing root_dir to real TRAX-GHOST root
    project_root = Path(__file__).resolve().parents[1]
    ctx = AppContext(root_dir=project_root)
    ctx.config.set("backup_dir", str(tmp_path / "backups"), persist=False)
    return ctx


class _MockSecurityHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/api/leaky":
            body = b'Traceback (most recent call last):\n  File "app.py", line 12\n'
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("X-Powered-By", "MockExpress/1.0")
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/secure")
            self.end_headers()
            return

        body = b"<html><body><h1>TRAX GHOST TEST TARGET</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture()
def mock_http_server() -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockSecurityHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
