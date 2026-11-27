"""Tests for Report Generator, Scan History, and Plugin Manager."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ghost.core.bootstrap import AppContext
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import ValidationError


def test_report_generation_html_json_txt_and_xss_escape(
    isolated_ctx: AppContext, tmp_path: Path
) -> None:
    # Seed a scan with HTML-unsafe characters to confirm escaping
    res = ModuleResult(
        module_id="website",
        module_name="WEBSITE SECURITY",
        target="https://example.com/<script>alert(1)</script>",
        summary="Report test <img src=x onerror=alert(1)>",
        findings=[
            Finding(
                title="Header <script>bad()</script>",
                severity=Severity.MEDIUM,
                description="Escaping verification",
                evidence="<b>raw</b>",
                recommendation="Escape output",
            )
        ],
    )
    scan_id = isolated_ctx.db.save_scan_result(res)
    rep_mod = isolated_ctx.registry.get("reports")

    html_out = rep_mod.run(scan_id=scan_id, fmt="html", output_dir=str(tmp_path))
    html_text = Path(html_out.data["file_path"]).read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text

    json_out = rep_mod.run(scan_id=scan_id, fmt="json", output_dir=str(tmp_path))
    parsed = json.loads(Path(json_out.data["file_path"]).read_text(encoding="utf-8"))
    assert parsed["tool"] == "TRAX GHOST"

    txt_out = rep_mod.run(scan_id=scan_id, fmt="txt", output_dir=str(tmp_path))
    txt_text = Path(txt_out.data["file_path"]).read_text(encoding="utf-8")
    assert "ASSESSMENT SUMMARY" in txt_text


def test_history_search_filter_view_export_delete(
    isolated_ctx: AppContext, tmp_path: Path
) -> None:
    isolated_ctx.registry.get("monitor").run()
    isolated_ctx.registry.get("wifi").run()

    hist = isolated_ctx.registry.get("history")
    all_scans = hist.run(action="list")
    assert len(all_scans.data["scans"]) >= 2

    only_mon = hist.run(action="list", module_filter="monitor")
    assert all(s["module_id"] == "monitor" for s in only_mon.data["scans"])

    exp_path = tmp_path / "hist.json"
    exp_res = hist.run(action="export", export_path=str(exp_path))
    assert exp_path.exists()
    assert exp_res.data["count"] >= 2

    target_id = int(only_mon.data["scans"][0]["id"])
    viewed = hist.run(action="view", scan_id=target_id)
    assert viewed.data["scan"]["id"] == target_id

    deleted = hist.run(action="delete", scan_id=target_id)
    assert deleted.data["deleted_id"] == target_id


def test_plugin_validation_requires_approval_before_enable(
    isolated_ctx: AppContext,
) -> None:
    pm = isolated_ctx.registry.get("plugins")
    listed = pm.run(action="list")
    ids = {p["plugin_id"] for p in listed.data["plugins"]}
    assert "example_header_audit" in ids

    # Must not enable without explicit approval
    with pytest.raises(ValueError):
        pm.run(action="enable", plugin_id="example_header_audit")

    pm.run(action="approve", plugin_id="example_header_audit", approve=True)
    enabled = pm.run(action="enable", plugin_id="example_header_audit")
    assert enabled.data["enabled"] is True

    loaded_mod = isolated_ctx.registry.get("example_header_audit")
    assert loaded_mod is not None
    plug_res = loaded_mod.run(headers={"X-Content-Type-Options": "nosniff"})
    assert "missing" in plug_res.data

    pm.run(action="disable", plugin_id="example_header_audit")
    assert isolated_ctx.registry.get("example_header_audit") is None
