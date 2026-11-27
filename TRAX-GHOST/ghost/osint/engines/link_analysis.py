"""Link Analysis & Visualization Engines: Gephi (GEXF/GraphML) and Maltego (CSV/Graph)."""

from __future__ import annotations

import csv
import html
import io
import time
from pathlib import Path
from typing import Any

from ghost.osint.engines.base import BaseOSINTEngine
from ghost.osint.models import (
    ConfidenceLevel,
    EngineExecutionResult,
    NormalizedFinding,
    VerificationStatus,
)


LINK_CAUTION = "Do not automatically assume two records belong to the same individual."


def build_investigation_graph(
    target: str, category: str, findings: list[dict[str, Any]]
) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = [
        {"id": "target", "label": target, "type": category, "group": "root"}
    ]
    edges: list[dict[str, Any]] = []
    seen_nodes = {"target"}

    for idx, f in enumerate(findings):
        eng = str(f.get("engine_name", "engine"))
        eng_id = f"engine:{eng}"
        if eng_id not in seen_nodes:
            seen_nodes.add(eng_id)
            nodes.append({"id": eng_id, "label": eng, "type": "engine", "group": "engine"})
            edges.append({"source": "target", "target": eng_id, "relation": "queried_by"})

        f_id = f"finding:{f.get('id', idx)}"
        if f_id not in seen_nodes:
            seen_nodes.add(f_id)
            nodes.append(
                {
                    "id": f_id,
                    "label": str(f.get("finding_title", "Finding"))[:70],
                    "type": str(f.get("finding_category", category)),
                    "confidence": f.get("confidence_level", "medium"),
                    "url": f.get("public_source_url", ""),
                    "group": "finding",
                }
            )
            edges.append(
                {
                    "source": eng_id,
                    "target": f_id,
                    "relation": f"reported ({f.get('verification_status', 'unverified')})",
                }
            )

    return {
        "nodes": nodes,
        "edges": edges,
        "disclaimer": LINK_CAUTION,
    }


def render_gexf(graph: dict[str, Any]) -> str:
    esc = html.escape
    node_xml = "\n".join(
        f'      <node id="{esc(str(n["id"]))}" label="{esc(str(n["label"]))}" />'
        for n in graph["nodes"]
    )
    edge_xml = "\n".join(
        f'      <edge id="{i}" source="{esc(str(e["source"]))}" target="{esc(str(e["target"]))}" label="{esc(str(e["relation"]))}" />'
        for i, e in enumerate(graph["edges"])
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<gexf xmlns="http://gexf.net/1.3" version="1.3">\n'
        '  <graph mode="static" defaultedgetype="directed">\n'
        "    <nodes>\n"
        f"{node_xml}\n"
        "    </nodes>\n"
        "    <edges>\n"
        f"{edge_xml}\n"
        "    </edges>\n"
        "  </graph>\n"
        "</gexf>\n"
    )


def render_maltego_csv(graph: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Source", "Relation", "Target", "Notice"])
    for e in graph["edges"]:
        writer.writerow([e["source"], e["relation"], e["target"], LINK_CAUTION])
    return buf.getvalue()


class GephiEngine(BaseOSINTEngine):
    engine_id = "gephi"
    name = "Gephi (GEXF Export)"
    category = "link"
    license_name = "GPL-3.0 / CDDL (Gephi GEXF Format)"
    official_repo = "https://gephi.org/"
    install_instructions = "Built-in GEXF XML graph exporter compatible with Gephi desktop."
    builtin_local = True

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        inv_id = int(target) if str(target).isdigit() else None
        findings_raw = self.repo.get_findings(inv_id) if inv_id else []
        inv = self.repo.get_investigation(inv_id) if inv_id else None
        root_label = inv["target"] if inv else str(target)
        cat = inv["category"] if inv else "link"

        graph = build_investigation_graph(root_label, cat, findings_raw)
        gexf_xml = render_gexf(graph)
        out_path = self.config.reports_dir / f"osint_graph_{inv_id or 'preview'}.gexf"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(gexf_xml, encoding="utf-8")

        finding = NormalizedFinding(
            investigation_id=inv_id,
            engine_name=self.name,
            finding_category="link",
            finding_title=f"Generated Gephi GEXF graph ({len(graph['nodes'])} nodes, {len(graph['edges'])} edges)",
            verification_status=VerificationStatus.VERIFIED,
            confidence_level=ConfidenceLevel.HIGH,
            confidence_score=1.0,
            evidence_reference=str(out_path),
            error_or_limitation=LINK_CAUTION,
            summary=f"Saved GEXF file to {out_path}",
            metadata={"graph": graph, "file_path": str(out_path)},
        )
        return EngineExecutionResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            category=self.category,
            target=str(target),
            status="completed",
            findings=[finding],
            raw_count=1,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )


class MaltegoEngine(BaseOSINTEngine):
    engine_id = "maltego"
    name = "Maltego (Entity Graph CSV)"
    category = "link"
    license_name = "Maltego Graph CSV Import Format"
    official_repo = "https://www.maltego.com/"
    install_instructions = "Built-in Maltego entity-edge CSV exporter for Maltego Graph import."
    builtin_local = True

    def execute(self, target: str, *, timeout: float = 15.0, options: dict[str, Any] | None = None) -> EngineExecutionResult:
        t0 = time.perf_counter()
        inv_id = int(target) if str(target).isdigit() else None
        findings_raw = self.repo.get_findings(inv_id) if inv_id else []
        inv = self.repo.get_investigation(inv_id) if inv_id else None
        root_label = inv["target"] if inv else str(target)
        cat = inv["category"] if inv else "link"

        graph = build_investigation_graph(root_label, cat, findings_raw)
        csv_text = render_maltego_csv(graph)
        out_path = self.config.reports_dir / f"osint_maltego_{inv_id or 'preview'}.csv"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(csv_text, encoding="utf-8")

        finding = NormalizedFinding(
            investigation_id=inv_id,
            engine_name=self.name,
            finding_category="link",
            finding_title=f"Generated Maltego entity CSV ({len(graph['edges'])} relationships)",
            verification_status=VerificationStatus.VERIFIED,
            confidence_level=ConfidenceLevel.HIGH,
            confidence_score=1.0,
            evidence_reference=str(out_path),
            error_or_limitation=LINK_CAUTION,
            summary=f"Saved Maltego CSV to {out_path}",
            metadata={"graph": graph, "file_path": str(out_path)},
        )
        return EngineExecutionResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            category=self.category,
            target=str(target),
            status="completed",
            findings=[finding],
            raw_count=1,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
