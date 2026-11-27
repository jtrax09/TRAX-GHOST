import React, { useMemo, useState } from "react";
import { AlertTriangle, ExternalLink, Maximize2, RotateCcw } from "lucide-react";
import type { LinkGraphData, LinkGraphNode } from "../types/osint";

interface LinkGraphCanvasProps {
  graph: LinkGraphData;
}

interface PositionedNode extends LinkGraphNode {
  x: number;
  y: number;
}

export const LinkGraphCanvas: React.FC<LinkGraphCanvasProps> = ({ graph }) => {
  const [selectedNode, setSelectedNode] = useState<PositionedNode | null>(null);
  const [zoom, setZoom] = useState(1);

  const layout = useMemo(() => {
    const width = 920;
    const height = 540;
    const cx = width / 2;
    const cy = height / 2;

    const rootNodes = graph.nodes.filter((n) => n.group === "root");
    const engineNodes = graph.nodes.filter((n) => n.group === "engine");
    const findingNodes = graph.nodes.filter((n) => n.group === "finding");

    const posMap = new Map<string, PositionedNode>();

    rootNodes.forEach((n) => {
      posMap.set(n.id, { ...n, x: cx, y: cy });
    });

    const engRadius = 135;
    engineNodes.forEach((n, idx) => {
      const angle = (idx / Math.max(1, engineNodes.length)) * Math.PI * 2 - Math.PI / 2;
      posMap.set(n.id, {
        ...n,
        x: cx + Math.cos(angle) * engRadius,
        y: cy + Math.sin(angle) * engRadius,
      });
    });

    const findRadius = 235;
    findingNodes.forEach((n, idx) => {
      const angle = (idx / Math.max(1, findingNodes.length)) * Math.PI * 2 - Math.PI / 2;
      const ringOffset = idx % 2 === 0 ? 0 : 28;
      posMap.set(n.id, {
        ...n,
        x: cx + Math.cos(angle) * (findRadius + ringOffset),
        y: cy + Math.sin(angle) * (findRadius + ringOffset),
      });
    });

    return { width, height, posMap, positioned: Array.from(posMap.values()) };
  }, [graph]);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-4 bg-[#F59E0B]/10 border border-[#F59E0B]/30 rounded-md px-4 py-2.5 text-xs text-[#FCD34D]">
        <div className="flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 text-[#F59E0B]" />
          <span>{graph.disclaimer}</span>
        </div>
        <div className="flex items-center gap-2 font-mono shrink-0">
          <span>{graph.nodes.length} NODES</span>
          <span className="text-[#64748B]">/</span>
          <span>{graph.edges.length} EDGES</span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
        <div className="lg:col-span-3 bg-[#0B0E12] border border-[#1F2730] rounded-lg relative overflow-hidden">
          <div className="absolute top-3 right-3 z-10 flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.15).toFixed(2))))}
              className="px-2.5 py-1 text-xs font-mono bg-[#11151A] border border-[#24303D] rounded text-[#CBD5E1] hover:border-[#00FF88] cursor-pointer"
            >
              +
            </button>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.65, Number((z - 0.15).toFixed(2))))}
              className="px-2.5 py-1 text-xs font-mono bg-[#11151A] border border-[#24303D] rounded text-[#CBD5E1] hover:border-[#00FF88] cursor-pointer"
            >
              -
            </button>
            <button
              type="button"
              onClick={() => setZoom(1)}
              className="px-2 py-1 text-xs font-mono bg-[#11151A] border border-[#24303D] rounded text-[#CBD5E1] hover:border-[#00FF88] cursor-pointer"
              title="Reset zoom"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          </div>

          <svg
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            className="w-full h-[480px] select-none"
          >
            <g
              transform={`translate(${(layout.width * (1 - zoom)) / 2}, ${
                (layout.height * (1 - zoom)) / 2
              }) scale(${zoom})`}
            >
              {graph.edges.map((e, idx) => {
                const src = layout.posMap.get(e.source);
                const dst = layout.posMap.get(e.target);
                if (!src || !dst) return null;
                return (
                  <line
                    key={`${e.source}-${e.target}-${idx}`}
                    x1={src.x}
                    y1={src.y}
                    x2={dst.x}
                    y2={dst.y}
                    stroke="#24303D"
                    strokeWidth={1.2}
                  />
                );
              })}

              {layout.positioned.map((node) => {
                const isSelected = selectedNode?.id === node.id;
                const fill =
                  node.group === "root"
                    ? "#00FF88"
                    : node.group === "engine"
                      ? "#22D3EE"
                      : "#E2E8F0";
                const radius = node.group === "root" ? 16 : node.group === "engine" ? 10 : 7;

                return (
                  <g
                    key={node.id}
                    transform={`translate(${node.x}, ${node.y})`}
                    onClick={() => setSelectedNode(node)}
                    className="cursor-pointer"
                  >
                    <circle
                      r={radius + (isSelected ? 4 : 0)}
                      fill={fill}
                      fillOpacity={node.group === "finding" ? 0.85 : 0.95}
                      stroke={isSelected ? "#FFFFFF" : "#07090B"}
                      strokeWidth={isSelected ? 2 : 1.5}
                    />
                    <text
                      y={radius + 13}
                      textAnchor="middle"
                      fill="#94A3B8"
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {node.label.length > 22 ? `${node.label.slice(0, 20)}...` : node.label}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>

          <div className="px-4 py-2 border-t border-[#1F2730] bg-[#11151A] flex items-center gap-6 text-[11px] font-mono text-[#94A3B8]">
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-[#00FF88] inline-block" /> Target
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-[#22D3EE] inline-block" /> Engine
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-[#E2E8F0] inline-block" /> Finding
            </span>
          </div>
        </div>

        <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-4 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-xs font-mono uppercase tracking-wider text-[#94A3B8]">
                Entity Inspector
              </h3>
              <Maximize2 className="w-3.5 h-3.5 text-[#64748B]" />
            </div>

            {selectedNode ? (
              <div className="space-y-3 text-sm">
                <div>
                  <div className="text-[11px] font-mono text-[#64748B] uppercase">Label</div>
                  <div className="text-white font-medium break-all mt-0.5">{selectedNode.label}</div>
                </div>
                <div>
                  <div className="text-[11px] font-mono text-[#64748B] uppercase">Group / Type</div>
                  <div className="text-[#00FF88] font-mono text-xs mt-0.5">
                    {selectedNode.group} · {selectedNode.type}
                  </div>
                </div>
                {selectedNode.confidence && (
                  <div>
                    <div className="text-[11px] font-mono text-[#64748B] uppercase">Confidence</div>
                    <div className="text-[#CBD5E1] font-mono text-xs mt-0.5 uppercase">
                      {selectedNode.confidence}
                    </div>
                  </div>
                )}
                {selectedNode.url && (
                  <div>
                    <div className="text-[11px] font-mono text-[#64748B] uppercase">Source URL</div>
                    <a
                      href={selectedNode.url}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-xs text-[#22D3EE] hover:underline break-all mt-0.5"
                    >
                      <span>{selectedNode.url}</span>
                      <ExternalLink className="w-3 h-3 shrink-0" />
                    </a>
                  </div>
                )}
              </div>
            ) : (
              <p className="text-xs text-[#64748B] leading-relaxed">
                Click any node in the graph to inspect entity attributes, engine source, confidence, and public reference URL.
              </p>
            )}
          </div>

          <div className="pt-4 mt-4 border-t border-[#1F2730] text-[11px] text-[#64748B] font-mono">
            Supports Gephi (.gexf) & Maltego (.csv) exports.
          </div>
        </div>
      </div>
    </div>
  );
};
