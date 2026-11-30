"""Integration tests for FastAPI OSINT endpoints, auth, WebSockets, and TRAX GHOST OSINT CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image
from rich.console import Console

from ghost.cli.commands import dispatch_command
from ghost.core.bootstrap import AppContext
from ghost.osint.api.app import create_osint_app


def _make_authed_client(tmp_path: Path) -> tuple[TestClient, dict[str, str]]:
    app = create_osint_app(root_dir=tmp_path)
    client = TestClient(app)

    st = client.get("/api/osint/auth/status").json()
    assert st["auth_required"] is True

    sess = client.post("/api/osint/auth/session", json={"passcode": "op-pass-1234"})
    assert sess.status_code == 200
    token = sess.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    return client, headers


def test_fastapi_auth_engines_investigation_reports_and_upload(tmp_path: Path) -> None:
    client, headers = _make_authed_client(tmp_path)

    # Unauthenticated access rejected
    unauth = client.get("/api/osint/engines")
    assert unauth.status_code == 401

    # Wrong passcode rejected after workspace claimed
    bad_login = client.post("/api/osint/auth/session", json={"passcode": "wrong-pass"})
    assert bad_login.status_code == 401

    # Engines & dashboard status
    eng_res = client.get("/api/osint/engines", headers=headers)
    assert eng_res.status_code == 200
    assert len(eng_res.json()["engines"]) == 35

    stat_res = client.get("/api/osint/status", headers=headers)
    assert stat_res.status_code == 200
    assert stat_res.json()["engines_total"] == 35

    # System Health real-time + historical telemetry (authenticated)
    unauth_health = client.get("/api/osint/system-health")
    assert unauth_health.status_code == 401

    health_res = client.get("/api/osint/system-health?limit=30", headers=headers)
    assert health_res.status_code == 200
    health_payload = health_res.json()
    assert "current" in health_payload and "history" in health_payload
    assert len(health_payload["history"]) >= 1
    assert "cpu_percent" in health_payload["current"]
    assert "ram_percent" in health_payload["current"]
    assert "net_rx_kbps" in health_payload["current"]
    assert "net_tx_kbps" in health_payload["current"]

    # API settings never leak plaintext key
    put_res = client.put(
        "/api/osint/api-settings/virustotal",
        json={"api_key": "VT_TEST_SECRET_VALUE_9999", "rate_limit_rpm": 4},
        headers=headers,
    )
    assert put_res.status_code == 200
    assert "VT_TEST_SECRET" not in put_res.text

    get_apis = client.get("/api/osint/api-settings", headers=headers)
    assert get_apis.status_code == 200
    assert "VT_TEST_SECRET" not in get_apis.text

    # Upload evidence image & verify auto-extraction
    buf = io.BytesIO()
    Image.new("RGB", (32, 32), color=(10, 200, 120)).save(buf, format="PNG")
    buf.seek(0)
    up_res = client.post(
        "/api/osint/evidence/upload",
        files={"file": ("sample.png", buf, "image/png")},
        data={"notes": "api-test-upload"},
        headers=headers,
    )
    assert up_res.status_code == 200
    inv_id = up_res.json()["investigation"]["id"]

    # Results + Link Graph
    res_data = client.get(f"/api/osint/investigations/{inv_id}/results", headers=headers)
    assert res_data.status_code == 200
    assert len(res_data.json()["findings"]) == 1

    graph_res = client.get(f"/api/osint/link-graph/{inv_id}", headers=headers)
    assert graph_res.status_code == 200
    assert len(graph_res.json()["nodes"]) >= 2

    # Export and download report
    rep_exp = client.post(
        "/api/osint/reports/export",
        json={"investigation_id": inv_id, "format": "html"},
        headers=headers,
    )
    assert rep_exp.status_code == 200
    rep_id = rep_exp.json()["id"]

    dl_res = client.get(f"/api/osint/reports/{rep_id}/download", headers=headers)
    assert dl_res.status_code == 200
    assert "TRAX GHOST" in dl_res.text

    # Create investigation, run synchronously, and test cancel endpoint
    create_inv = client.post(
        "/api/osint/investigations",
        json={"category": "link", "target": str(inv_id), "engines": ["gephi"], "auto_run": False},
        headers=headers,
    )
    assert create_inv.status_code == 200
    link_inv_id = create_inv.json()["id"]

    run_res = client.post(
        f"/api/osint/investigations/{link_inv_id}/run?background=false",
        headers=headers,
    )
    assert run_res.status_code == 200
    assert run_res.json()["status"] == "completed"

    # WebSocket live connection check
    with client.websocket_connect(f"/ws/osint/investigations/{link_inv_id}") as ws:
        msg = ws.receive_json()
        assert msg["investigation_id"] == link_inv_id
        assert msg["status"] == "completed"


def test_osint_cli_commands(isolated_ctx: AppContext, tmp_path: Path) -> None:
    con = Console(file=io.StringIO(), width=120)

    r_dash = dispatch_command(isolated_ctx, ["osint", "dashboard"], con)
    assert r_dash is not None and r_dash.module_id == "osint"

    r_eng = dispatch_command(isolated_ctx, ["osint", "engines"], con)
    assert r_eng is not None and r_eng.data["count"] == 35

    img_path = tmp_path / "cli_sample.png"
    Image.new("RGB", (24, 24), color=(255, 0, 128)).save(img_path, format="PNG")
    r_run = dispatch_command(
        isolated_ctx,
        ["--offline", "osint", "run", "image", str(img_path), "--engines", "exiftool"],
        con,
    )
    assert r_run is not None
    inv_id = r_run.data["id"]

    r_hist = dispatch_command(isolated_ctx, ["osint", "history"], con)
    assert r_hist is not None and len(r_hist.data["investigations"]) >= 1

    r_rep = dispatch_command(
        isolated_ctx,
        ["osint", "report", "--investigation-id", str(inv_id), "--format", "json"],
        con,
    )
    assert r_rep is not None
    rep_path = Path(r_rep.data["file_path"])
    assert rep_path.is_file()
    parsed = json.loads(rep_path.read_text(encoding="utf-8"))
    assert parsed["investigation"]["id"] == inv_id
