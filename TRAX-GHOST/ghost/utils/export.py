"""HTML, JSON, and TXT report rendering with safe HTML escaping."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ghost.core.constants import APP_NAME, APP_VERSION, DEVELOPER


def build_report_payload(
    *,
    title: str,
    target: str,
    module_name: str,
    authorized_scope: str,
    findings: list[dict[str, Any]],
    recommendations: list[str],
    summary: str,
    raw_data: dict[str, Any] | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    return {
        "title": title,
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "tool": APP_NAME,
        "version": APP_VERSION,
        "developer": DEVELOPER,
        "module": module_name,
        "target": target,
        "authorized_scope": authorized_scope,
        "summary": summary,
        "findings": findings,
        "recommendations": recommendations,
        "data": raw_data or {},
    }


def render_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, default=str)


def render_txt(payload: dict[str, Any]) -> str:
    lines: list[str] = [
        "=" * 78,
        f"{payload['tool']} v{payload['version']} — {payload['developer']}",
        f"REPORT: {payload['title']}",
        "=" * 78,
        f"Date / Time (UTC) : {payload['generated_at']}",
        f"Module            : {payload['module']}",
        f"Target            : {payload['target']}",
        f"Authorized Scope  : {payload['authorized_scope']}",
        "",
        "ASSESSMENT SUMMARY",
        "-" * 78,
        str(payload["summary"] or "Assessment completed."),
        "",
        f"FINDINGS ({len(payload['findings'])})",
        "-" * 78,
    ]
    if not payload["findings"]:
        lines.append("No findings recorded.")
    else:
        for idx, f in enumerate(payload["findings"], 1):
            lines.extend(
                [
                    f"[{idx}] [{f.get('severity', 'INFO')}] {f.get('title', 'Finding')}",
                    f"    Description   : {f.get('description', '')}",
                    f"    Evidence      : {f.get('evidence', '') or 'N/A'}",
                    f"    Recommendation: {f.get('recommendation', '') or 'N/A'}",
                    f"    Source        : {f.get('source', 'local')}",
                    "",
                ]
            )
    lines.extend(["RECOMMENDATIONS", "-" * 78])
    recs = payload.get("recommendations") or []
    if not recs:
        lines.append("No additional recommendations.")
    else:
        for idx, rec in enumerate(recs, 1):
            lines.append(f"{idx}. {rec}")
    lines.append("=" * 78)
    return "\n".join(lines)


def render_html(payload: dict[str, Any]) -> str:
    esc = html.escape
    sev_colors = {
        "CRITICAL": "#ff3b5c",
        "HIGH": "#ff6b35",
        "MEDIUM": "#ffd166",
        "LOW": "#06d6a0",
        "INFO": "#00e5ff",
    }

    finding_rows = []
    for f in payload.get("findings", []):
        sev = str(f.get("severity", "INFO")).upper()
        color = sev_colors.get(sev, "#00e5ff")
        finding_rows.append(
            f"""
            <div class="finding">
              <div class="finding-head">
                <span class="sev" style="border-color:{color};color:{color};">{esc(sev)}</span>
                <strong>{esc(str(f.get('title', '')))}</strong>
                <span class="source">({esc(str(f.get('source', 'local')))})</span>
              </div>
              <p>{esc(str(f.get('description', '')))}</p>
              <p><em>Evidence:</em> <code>{esc(str(f.get('evidence', '') or 'N/A'))}</code></p>
              <p><em>Recommendation:</em> {esc(str(f.get('recommendation', '') or 'N/A'))}</p>
            </div>
            """
        )

    findings_html = "\n".join(finding_rows) if finding_rows else "<p>No findings recorded.</p>"
    recs_html = (
        "<ul>"
        + "".join(f"<li>{esc(str(r))}</li>" for r in payload.get("recommendations", []))
        + "</ul>"
        if payload.get("recommendations")
        else "<p>No additional recommendations.</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{esc(str(payload['title']))} — {esc(APP_NAME)}</title>
  <style>
    body {{ background:#090d0f; color:#e6edf3; font-family:Consolas,monospace; margin:0; padding:24px; }}
    .wrap {{ max-width:980px; margin:0 auto; border:1px solid #00ff88; padding:24px; background:#0d1317; }}
    h1,h2 {{ color:#00ff88; margin-top:0; }}
    .meta {{ display:grid; grid-template-columns:180px 1fr; gap:6px 12px; border-bottom:1px solid #1f2d36; padding-bottom:16px; margin-bottom:20px; }}
    .label {{ color:#00e5ff; }}
    .finding {{ border:1px solid #1f2d36; border-left:4px solid #ff00aa; padding:12px; margin-bottom:12px; background:#090d0f; }}
    .finding-head {{ display:flex; gap:10px; align-items:center; flex-wrap:wrap; }}
    .sev {{ border:1px solid; padding:2px 8px; font-weight:bold; font-size:12px; }}
    .source {{ color:#8b949e; font-size:12px; }}
    code {{ color:#ffd166; word-break:break-all; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>{esc(APP_NAME)} v{esc(APP_VERSION)} — SECURITY ASSESSMENT REPORT</h1>
    <div class="meta">
      <div class="label">Title</div><div>{esc(str(payload['title']))}</div>
      <div class="label">Developer</div><div>{esc(str(payload['developer']))}</div>
      <div class="label">Timestamp (UTC)</div><div>{esc(str(payload['generated_at']))}</div>
      <div class="label">Module</div><div>{esc(str(payload['module']))}</div>
      <div class="label">Target</div><div>{esc(str(payload['target']))}</div>
      <div class="label">Authorized Scope</div><div>{esc(str(payload['authorized_scope']))}</div>
    </div>
    <h2>Assessment Summary</h2>
    <p>{esc(str(payload['summary']))}</p>
    <h2>Findings ({len(payload.get('findings', []))})</h2>
    {findings_html}
    <h2>Recommendations</h2>
    {recs_html}
  </div>
</body>
</html>
"""


def write_report_file(
    output_dir: Path,
    base_name: str,
    fmt: str,
    payload: dict[str, Any],
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_base = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in base_name)
    fmt_clean = fmt.lower().strip()
    if fmt_clean == "json":
        content = render_json(payload)
    elif fmt_clean == "txt":
        content = render_txt(payload)
    elif fmt_clean == "html":
        content = render_html(payload)
    else:
        raise ValueError(f"Unsupported report format: {fmt}")

    target_path = output_dir / f"{safe_base}.{fmt_clean}"
    target_path.write_text(content, encoding="utf-8")
    return target_path
