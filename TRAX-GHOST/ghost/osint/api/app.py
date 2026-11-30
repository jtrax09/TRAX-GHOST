"""FastAPI backend for TRAX GHOST OSINT Intelligence Engine with auth, rate limiting & WebSockets."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Request,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from ghost.core.config import ConfigManager
from ghost.core.constants import APP_NAME, APP_VERSION
from ghost.core.validators import ValidationError
from ghost.osint.api.system_health import SystemHealthSampler
from ghost.osint.db.repository import OSINTRepository
from ghost.osint.db.session import OSINTDatabase
from ghost.osint.engine_manager import EngineManager
from ghost.osint.engines.link_analysis import build_investigation_graph
from ghost.osint.orchestrator import InvestigationOrchestrator


# --- Pydantic Schemas (Pydantic v1/v2 compatible) ---
class AuthSessionRequest(BaseModel):
    passcode: str = Field(..., min_length=4, max_length=128)


class CreateInvestigationRequest(BaseModel):
    category: str = Field(..., min_length=2, max_length=32)
    target: str = Field(..., min_length=1, max_length=512)
    engines: list[str] = Field(default_factory=list)
    title: str = Field(default="", max_length=255)
    authorized_scope: str = Field(default="authorized", max_length=255)
    auto_run: bool = False


class APISettingUpdateRequest(BaseModel):
    api_key: str | None = None
    enabled: bool | None = None
    rate_limit_rpm: int | None = Field(default=None, ge=1, le=600)
    timeout_seconds: float | None = Field(default=None, ge=1.0, le=60.0)


class ReportExportRequest(BaseModel):
    investigation_id: int
    format: str = Field(default="html")


# --- Security: Scrypt Operator Auth + In-Memory Bearer Sessions + Sliding-Window Rate Limiter ---
class OperatorAuthManager:
    def __init__(self, config: ConfigManager) -> None:
        self.config = config
        self._sessions: dict[str, float] = {}
        self._lock = threading.Lock()
        self._passcode_file = self.config.root_dir / "data" / ".operator_auth.json"
        self._sessions_file = self.config.root_dir / "data" / ".operator_sessions.json"
        self._load_sessions()

    @staticmethod
    def _token_digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _load_sessions(self) -> None:
        import json

        if not self._sessions_file.is_file():
            return
        try:
            raw = json.loads(self._sessions_file.read_text(encoding="utf-8"))
            now = time.time()
            if isinstance(raw, dict):
                self._sessions = {
                    str(k): float(v)
                    for k, v in raw.items()
                    if isinstance(v, (int, float)) and float(v) > now
                }
        except Exception:
            self._sessions = {}

    def _save_sessions(self) -> None:
        import json

        now = time.time()
        active = {k: v for k, v in self._sessions.items() if v > now}
        self._sessions = active
        try:
            self._sessions_file.parent.mkdir(parents=True, exist_ok=True)
            self._sessions_file.write_text(json.dumps(active), encoding="utf-8")
        except Exception:
            pass

    def _hash_passcode(self, passcode: str, salt_hex: str | None = None) -> tuple[str, str]:
        salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
        dk = hashlib.scrypt(passcode.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return salt.hex(), dk.hex()

    def is_claimed(self) -> bool:
        if os.environ.get("TRAX_GHOST_ADMIN_PASSCODE", "").strip():
            return True
        return self._passcode_file.is_file()

    def create_or_verify_session(self, passcode: str) -> str:
        env_pass = os.environ.get("TRAX_GHOST_ADMIN_PASSCODE", "").strip()
        if env_pass:
            if not hmac.compare_digest(passcode, env_pass):
                raise HTTPException(status_code=401, detail="Invalid operator passcode.")
        else:
            import json
            if not self._passcode_file.is_file():
                # First-run atomic setup/claim
                salt_hex, hash_hex = self._hash_passcode(passcode)
                self._passcode_file.parent.mkdir(parents=True, exist_ok=True)
                self._passcode_file.write_text(
                    json.dumps({"salt": salt_hex, "hash": hash_hex}),
                    encoding="utf-8",
                )
            else:
                stored = json.loads(self._passcode_file.read_text(encoding="utf-8"))
                _, cand_hex = self._hash_passcode(passcode, stored["salt"])
                if not hmac.compare_digest(cand_hex, stored["hash"]):
                    raise HTTPException(status_code=401, detail="Invalid operator passcode.")

        token = secrets.token_urlsafe(32)
        digest = self._token_digest(token)
        with self._lock:
            self._sessions[digest] = time.time() + 12 * 3600
            self._save_sessions()
        return token

    def verify_bearer(self, authorization: str | None) -> str:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Missing Bearer authentication token.")
        token = authorization.split(" ", 1)[1].strip()
        static_env_token = os.environ.get("TRAX_GHOST_API_TOKEN", "").strip()
        if static_env_token and hmac.compare_digest(token, static_env_token):
            return "env-operator"
        digest = self._token_digest(token)
        with self._lock:
            exp = self._sessions.get(digest)
            if exp is None or exp < time.time():
                if digest in self._sessions:
                    self._sessions.pop(digest, None)
                    self._save_sessions()
                raise HTTPException(status_code=401, detail="Invalid or expired session token.")
        return "operator"


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int = 240, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        now = time.time()
        with self._lock:
            q = self._hits[key]
            while q and q[0] < now - self.window_seconds:
                q.popleft()
            if len(q) >= self.max_requests:
                raise HTTPException(status_code=429, detail="Rate limit exceeded. Slow down requests.")
            q.append(now)


class WSProgressHub:
    def __init__(self) -> None:
        self._clients: dict[int, set[WebSocket]] = defaultdict(set)
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, investigation_id: int, ws: WebSocket) -> None:
        await ws.accept()
        self._clients[investigation_id].add(ws)

    def disconnect(self, investigation_id: int, ws: WebSocket) -> None:
        self._clients[investigation_id].discard(ws)

    def broadcast_sync(self, payload: dict[str, Any]) -> None:
        inv_id = int(payload.get("investigation_id", 0))
        sockets = list(self._clients.get(inv_id, set()))
        if not sockets or self._loop is None:
            return
        for ws in sockets:
            try:
                asyncio.run_coroutine_threadsafe(ws.send_json(payload), self._loop)
            except Exception:
                pass


def create_osint_app(root_dir: Path | None = None) -> FastAPI:
    config = ConfigManager(root_dir=root_dir)
    osint_db = OSINTDatabase(db_path=config.db_path, root_dir=config.root_dir)
    repo = OSINTRepository(osint_db)
    engine_mgr = EngineManager(config, repo)
    engine_mgr.check_all(sync_db=True)
    orchestrator = InvestigationOrchestrator(config, repo, engine_mgr)
    auth_mgr = OperatorAuthManager(config)
    limiter = SlidingWindowRateLimiter()
    ws_hub = WSProgressHub()
    health_sampler = SystemHealthSampler(interval_seconds=1.5, max_samples=300)

    allowed_origins = ["http://127.0.0.1:3000", "http://localhost:3000"]
    app_url = os.environ.get("APP_URL", "").strip().rstrip("/")
    if app_url and app_url not in allowed_origins and app_url != "MY_APP_URL":
        allowed_origins.append(app_url)

    app = FastAPI(title=f"{APP_NAME} OSINT Engine API", version=APP_VERSION)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$|^https://[a-zA-Z0-9-]+\.([a-z0-9-]+\.)?run\.app$",
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.on_event("startup")
    async def _capture_loop() -> None:
        ws_hub.set_loop(asyncio.get_running_loop())
        health_sampler.start()

    @app.on_event("shutdown")
    async def _stop_telemetry() -> None:
        health_sampler.stop()

    def require_operator(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> str:
        client_ip = request.client.host if request.client else "local"
        limiter.check(client_ip)
        return auth_mgr.verify_bearer(authorization)

    def _spawn_background_run(investigation_id: int) -> None:
        def _worker() -> None:
            try:
                orchestrator.run_investigation(
                    investigation_id, on_progress=ws_hub.broadcast_sync
                )
            except Exception as exc:
                repo.update_investigation(
                    investigation_id, status="failed", summary=f"Execution failed: {exc}"
                )

        threading.Thread(target=_worker, daemon=True).start()

    # --- Auth Endpoints ---
    @app.get("/api/osint/auth/status")
    def auth_status() -> dict[str, Any]:
        return {
            "claimed": auth_mgr.is_claimed(),
            "auth_required": True,
            "app_name": APP_NAME,
            "version": APP_VERSION,
        }

    @app.post("/api/osint/auth/session")
    def auth_session(body: AuthSessionRequest, request: Request) -> dict[str, Any]:
        limiter.check(f"auth:{request.client.host if request.client else 'local'}")
        token = auth_mgr.create_or_verify_session(body.passcode)
        return {"access_token": token, "token_type": "bearer", "role": "operator"}

    # --- Required OSINT API Endpoints ---
    @app.get("/api/osint/engines")
    def list_engines(_op: str = Depends(require_operator)) -> dict[str, Any]:
        avail = engine_mgr.check_all(sync_db=True)
        return {"engines": [a.to_dict() for a in avail]}

    @app.post("/api/osint/engines/{engine_id}/test")
    def test_engine(engine_id: str, _op: str = Depends(require_operator)) -> dict[str, Any]:
        try:
            return engine_mgr.test_engine(engine_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/osint/status")
    def dashboard_status(_op: str = Depends(require_operator)) -> dict[str, Any]:
        engine_mgr.check_all(sync_db=True)
        stats = repo.get_dashboard_stats()
        stats["offline_mode"] = config.offline_mode
        return stats

    @app.get("/api/osint/system-health")
    def get_system_health(
        limit: int = 120,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        clamped = max(1, min(limit, 300))
        return health_sampler.get_snapshot(limit=clamped)

    @app.post("/api/osint/investigations")
    def create_investigation(
        body: CreateInvestigationRequest,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        try:
            inv = orchestrator.create_and_validate(
                category=body.category,
                target=body.target,
                engine_ids=body.engines or None,
                title=body.title,
                authorized_scope=body.authorized_scope,
            )
            if body.auto_run:
                _spawn_background_run(int(inv["id"]))
            return inv
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/osint/investigations")
    def get_investigations(
        category: str | None = None,
        limit: int = 50,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        return {"investigations": repo.list_investigations(category=category, limit=limit)}

    @app.get("/api/osint/investigations/{investigation_id}")
    def get_investigation(
        investigation_id: int,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        inv = repo.get_investigation(investigation_id)
        if inv is None:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        inv["logs"] = repo.get_logs(investigation_id)
        inv["evidence"] = repo.list_evidence(investigation_id=investigation_id)
        return inv

    @app.post("/api/osint/investigations/{investigation_id}/run")
    def run_investigation(
        investigation_id: int,
        background: bool = True,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        inv = repo.get_investigation(investigation_id)
        if inv is None:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        if background:
            _spawn_background_run(investigation_id)
            return {"investigation_id": investigation_id, "status": "running", "background": True}
        return orchestrator.run_investigation(investigation_id, on_progress=ws_hub.broadcast_sync)

    @app.post("/api/osint/investigations/{investigation_id}/cancel")
    def cancel_investigation(
        investigation_id: int,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        inv = repo.get_investigation(investigation_id)
        if inv is None:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        cancelled = orchestrator.cancel(investigation_id)
        return {"investigation_id": investigation_id, "cancelled": cancelled}

    @app.get("/api/osint/investigations/{investigation_id}/results")
    def get_investigation_results(
        investigation_id: int,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        inv = repo.get_investigation(investigation_id)
        if inv is None:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        return {
            "investigation": inv,
            "findings": repo.get_findings(investigation_id),
            "logs": repo.get_logs(investigation_id),
            "evidence": repo.list_evidence(investigation_id=investigation_id),
        }

    @app.get("/api/osint/link-graph/{investigation_id}")
    def get_link_graph(
        investigation_id: int,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        inv = repo.get_investigation(investigation_id)
        if inv is None:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        findings = repo.get_findings(investigation_id)
        return build_investigation_graph(inv["target"], inv["category"], findings)

    @app.get("/api/osint/reports")
    def get_reports(_op: str = Depends(require_operator)) -> dict[str, Any]:
        return {"reports": repo.list_reports()}

    @app.post("/api/osint/reports/export")
    def create_report(
        body: ReportExportRequest,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        from ghost.osint.reports import export_osint_report
        try:
            return export_osint_report(
                repo,
                investigation_id=body.investigation_id,
                fmt=body.format,
                reports_dir=config.reports_dir,
            )
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/osint/reports/{report_id}/download")
    def download_report(
        report_id: int,
        _op: str = Depends(require_operator),
    ) -> FileResponse:
        rec = repo.get_report(report_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="Report not found.")
        fpath = Path(rec["file_path"]).resolve()
        base = config.reports_dir.resolve()
        if not str(fpath).startswith(str(base) + os.sep) or not fpath.is_file():
            raise HTTPException(status_code=404, detail="Report file missing.")
        return FileResponse(path=str(fpath), filename=fpath.name)

    @app.get("/api/osint/api-settings")
    def get_api_settings(_op: str = Depends(require_operator)) -> dict[str, Any]:
        return {"providers": repo.list_api_settings()}

    @app.put("/api/osint/api-settings/{provider}")
    def update_api_setting(
        provider: str,
        body: APISettingUpdateRequest,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        updated = repo.set_api_key(
            provider,
            api_key=body.api_key,
            enabled=body.enabled,
            rate_limit_rpm=body.rate_limit_rpm,
            timeout_seconds=body.timeout_seconds,
        )
        engine_mgr.check_all(sync_db=True)
        return updated

    @app.post("/api/osint/evidence/upload")
    async def upload_evidence(
        file: UploadFile = File(...),
        notes: str = Form(default=""),
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        safe_name = Path(file.filename or "evidence.bin").name
        safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in safe_name)
        evidence_dir = config.root_dir / "data" / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        dest = (evidence_dir / f"{int(time.time())}_{safe_name}").resolve()
        if not str(dest).startswith(str(evidence_dir.resolve()) + os.sep):
            raise HTTPException(status_code=400, detail="Invalid filename.")
        content = await file.read()
        if len(content) > 25 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Evidence file exceeds 25 MB limit.")
        dest.write_bytes(content)

        inv = orchestrator.create_and_validate(
            category="image",
            target=str(dest),
            engine_ids=["exiftool"],
            title=f"Image Forensics — {safe_name}",
        )
        exif = engine_mgr.get("exiftool")
        res = exif.execute(str(dest), options={"investigation_id": inv["id"], "notes": notes})
        repo.replace_findings(inv["id"], res.findings)
        repo.update_investigation(
            inv["id"],
            status="completed",
            progress_pct=100,
            summary=f"Extracted metadata & hashes for {safe_name}",
        )
        return {
            "investigation": repo.get_investigation(inv["id"]),
            "findings": repo.get_findings(inv["id"]),
            "evidence": repo.list_evidence(investigation_id=inv["id"]),
        }

    @app.get("/api/osint/evidence")
    def list_evidence(_op: str = Depends(require_operator)) -> dict[str, Any]:
        return {"evidence": repo.list_evidence()}

    @app.websocket("/ws/osint/investigations/{investigation_id}")
    async def ws_investigation_progress(ws: WebSocket, investigation_id: int) -> None:
        await ws_hub.connect(investigation_id, ws)
        try:
            inv = repo.get_investigation(investigation_id)
            if inv:
                await ws.send_json(
                    {
                        "investigation_id": investigation_id,
                        "status": inv["status"],
                        "progress_pct": inv["progress_pct"],
                        "message": inv["summary"] or "Connected to investigation stream.",
                    }
                )
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            ws_hub.disconnect(investigation_id, ws)
        except Exception:
            ws_hub.disconnect(investigation_id, ws)

    return app


app = create_osint_app()
