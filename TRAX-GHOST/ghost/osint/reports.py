"""OSINT Report Generator supporting HTML, JSON, CSV, and TXT formats."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ghost.core.constants import APP_NAME, APP_VERSION, DEVELOPER
from ghost.core.validators import ValidationError
from ghost.osint.db.repository import OSINTRepository


def _build_osint_report_data(repo: OSINTRepository, investigation_id: int) -> dict[str, Any]:
    inv = repo.get_investigation(investigation_id)
    if inv is None:
        raise ValidationError(f"OSINT investigation #{investigation_id} not found.")
    findings = repo.get_findings(investigation_id)
    logs = repo.get_logs(investigation_id)
    evidence = repo.list_evidence(investigation_id=investigation_id)
    return {
        "brand": APP_NAME,
        "developer": DEVELOPER,
        "version": APP_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "investigation": inv,
        "findings": findings,
        "evidence": evidence,
        "logs": logs,
    }


def render_osint_json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, default=str)


def render_osint_csv(data: dict[str, Any]) -> str:
    inv = data["investigation"]
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Investigation ID",
            "Category",
            "Target",
            "Engine",
            "Title",
            "Public Source URL",
            "Verification Status",
            "Confidence Level",
            "Confidence Score",
            "Evidence Reference",
            "Errors / Limitations",
            "Timestamp",
        ]
    )
    for f in data["findings"]:
        writer.writerow(
            [
                inv["id"],
                inv["category"],
                inv["target"],
                ", ".join(f.get("sources") or [f.get("engine_name", "")]),
                f.get("finding_title", ""),
                f.get("public_source_url", ""),
                f.get("verification_status", ""),
                f.get("confidence_level", ""),
                f.get("confidence_score", ""),
                f.get("evidence_reference", ""),
                f.get("error_or_limitation", ""),
                f.get("retrieved_timestamp", ""),
            ]
        )
    return buf.getvalue()


def render_osint_txt(data: dict[str, Any]) -> str:
    inv = data["investigation"]
    lines = [
        "=" * 80,
        f"{data['brand']} v{data['version']} — OSINT INTELLIGENCE REPORT ({data['developer']})",
        "=" * 80,
        f"Investigation ID  : #{inv['id']}",
        f"Title             : {inv['title']}",
        f"Date / Time (UTC) : {data['generated_at']}",
        f"Input Category    : {inv['category']}",
        f"Target            : {inv['target']}",
        f"Selected Engines  : {', '.join(inv['selected_engines'])}",
        f"Status            : {inv['status']}",
        "",
        "INVESTIGATION SUMMARY",
        "-" * 80,
        inv["summary"] or "Investigation recorded.",
        "",
        f"NORMALIZED FINDINGS ({len(data['findings'])})",
        "-" * 80,
    ]
    for idx, f in enumerate(data["findings"], 1):
        lines.extend(
            [
                f"[{idx}] {f['finding_title']}",
                f"    Engines       : {', '.join(f.get('sources') or [f['engine_name']])}",
                f"    Verification  : {f['verification_status']} | Confidence: {f['confidence_level']} ({f['confidence_score']})",
                f"    Source URL    : {f.get('public_source_url') or 'N/A'}",
                f"    Evidence Ref  : {f.get('evidence_reference') or 'N/A'}",
                f"    Limitations   : {f.get('error_or_limitation') or 'None'}",
                f"    Summary       : {f.get('summary') or ''}",
                "",
            ]
        )
    lines.append("=" * 80)
    return "\n".join(lines)


def render_osint_html(data: dict[str, Any]) -> str:
    esc = html.escape
    inv = data["investigation"]
    cards = []
    for f in data["findings"]:
        sources = ", ".join(f.get("sources") or [f.get("engine_name", "")])
        url_val = str(f.get("public_source_url", ""))
        safe_link = (
            f'<a href="{esc(url_val)}" target="_blank" rel="noopener noreferrer">{esc(url_val)}</a>'
            if url_val.startswith(("http://", "https://"))
            else esc(url_val or "N/A")
        )
        cards.append(
            f"""
            <div class="finding">
              <div class="f-head">
                <span class="badge">{esc(str(f.get('verification_status', '')))}</span>
                <span class="badge conf">{esc(str(f.get('confidence_level', '')))}</span>
                <strong>{esc(str(f.get('finding_title', '')))}</strong>
              </div>
              <p class="meta">Engines: {esc(sources)} · Evidence: <code>{esc(str(f.get('evidence_reference') or 'N/A'))}</code></p>
              <p>{esc(str(f.get('summary') or ''))}</p>
              <p class="url">Source: {safe_link}</p>
              <p class="limit">Notice / Limitation: {esc(str(f.get('error_or_limitation') or 'None'))}</p>
            </div>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{esc(inv['title'])} — {esc(APP_NAME)} OSINT</title>
  <style>
    body {{ background:#090b0d; color:#e5e7eb; font-family:system-ui,sans-serif; margin:0; padding:24px; }}
    .wrap {{ max-width:1020px; margin:0 auto; background:#111418; border:1px solid #1f2937; padding:28px; }}
    h1,h2 {{ color:#00ff88; margin-top:0; }}
    .grid {{ display:grid; grid-template-columns:180px 1fr; gap:8px 16px; border-bottom:1px solid #1f2937; padding-bottom:16px; margin-bottom:20px; }}
    .k {{ color:#9ca3af; font-weight:600; }}
    .finding {{ background:#0b0e11; border:1px solid #1f2937; padding:14px; margin-bottom:12px; }}
    .f-head {{ display:flex; gap:10px; align-items:center; flex-wrap:wrap; }}
    .badge {{ border:1px solid #00ff88; color:#00ff88; padding:2px 8px; font-size:12px; text-transform:uppercase; }}
    .badge.conf {{ border-color:#38bdf8; color:#38bdf8; }}
    .meta,.limit,.url {{ font-size:13px; color:#9ca3af; }}
    a {{ color:#38bdf8; }}
    code {{ color:#facc15; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>{esc(APP_NAME)} v{esc(APP_VERSION)} — OSINT INVESTIGATION REPORT</h1>
    <div class="grid">
      <div class="k">Investigation ID</div><div>#{esc(str(inv['id']))}</div>
      <div class="k">Title</div><div>{esc(str(inv['title']))}</div>
      <div class="k">Generated (UTC)</div><div>{esc(str(data['generated_at']))}</div>
      <div class="k">Input Category</div><div>{esc(str(inv['category']))}</div>
      <div class="k">Target</div><div>{esc(str(inv['target']))}</div>
      <div class="k">Selected Engines</div><div>{esc(', '.join(inv['selected_engines']))}</div>
      <div class="k">Summary</div><div>{esc(str(inv['summary']))}</div>
    </div>
    <h2>Findings ({len(data['findings'])})</h2>
    {''.join(cards) if cards else '<p>No findings recorded.</p>'}
  </div>
</body>
</html>
"""


def export_osint_report(
    repo: OSINTRepository,
    *,
    investigation_id: int,
    fmt: str,
    reports_dir: Path,
) -> dict[str, Any]:
    fmt_clean = fmt.lower().strip()
    if fmt_clean not in {"html", "json", "csv", "txt"}:
        raise ValidationError(f"Unsupported OSINT report format: {fmt!r}")

    data = _build_osint_report_data(repo, investigation_id)
    renderers = {
        "html": render_osint_html,
        "json": render_osint_json,
        "csv": render_osint_csv,
        "txt": render_osint_txt,
    }
    content = renderers[fmt_clean](data)
    reports_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_path = reports_dir / f"osint_inv_{investigation_id}_{ts}.{fmt_clean}"
    out_path.write_text(content, encoding="utf-8")

    return repo.save_report(
        investigation_id=investigation_id,
        title=f"{data['investigation']['title']} ({fmt_clean.upper()})",
        fmt=fmt_clean,
        file_path=str(out_path),
    )
