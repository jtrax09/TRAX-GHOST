import React, { useState } from "react";
import { Download, ExternalLink, FileText, Network, RefreshCw, XCircle } from "lucide-react";
import type { OSINTClient } from "../api/osintClient";
import type {
  ExecutionLogRecord,
  InvestigationRecord,
  NormalizedFinding,
  ReportRecord,
} from "../types/osint";

interface InvestigationHistoryViewProps {
  client: OSINTClient;
  investigations: InvestigationRecord[];
  onRefresh: () => void;
  onOpenLinkGraph: (investigationId: number) => void;
}

export const InvestigationHistoryView: React.FC<InvestigationHistoryViewProps> = ({
  client,
  investigations,
  onRefresh,
  onOpenLinkGraph,
}) => {
  const [filterCat, setFilterCat] = useState("all");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [findings, setFindings] = useState<NormalizedFinding[]>([]);
  const [logs, setLogs] = useState<ExecutionLogRecord[]>([]);

  const categories = ["all", ...Array.from(new Set(investigations.map((i) => i.category)))];
  const visible = investigations.filter((i) => filterCat === "all" || i.category === filterCat);

  const inspectInvestigation = async (id: number) => {
    setSelectedId(id);
    const res = await client.getInvestigationResults(id);
    setFindings(res.findings);
    setLogs(res.logs);
  };

  const cancelRunning = async (id: number) => {
    await client.cancelInvestigation(id);
    onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-[#1F2730] pb-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">Investigation History</h2>
          <p className="text-sm text-[#94A3B8] mt-1">
            Audit trail of all OSINT investigations, engine execution logs, and normalized findings.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <select
            value={filterCat}
            onChange={(e) => setFilterCat(e.target.value)}
            className="bg-[#11151A] border border-[#24303D] rounded px-3 py-1.5 text-xs font-mono text-white"
          >
            {categories.map((c) => (
              <option key={c} value={c}>
                {c.toUpperCase()}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 bg-[#11151A] border border-[#24303D] hover:border-[#00FF88] rounded px-3 py-1.5 text-xs font-mono text-[#CBD5E1] cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div className="overflow-x-auto bg-[#11151A] border border-[#1F2730] rounded-lg">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="bg-[#0B0E12] border-b border-[#1F2730] text-[#94A3B8] font-mono uppercase">
              <th className="py-3 px-4">ID</th>
              <th className="py-3 px-4">Category</th>
              <th className="py-3 px-4">Target</th>
              <th className="py-3 px-4">Status</th>
              <th className="py-3 px-4">Summary</th>
              <th className="py-3 px-4 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1F2730]">
            {visible.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-6 px-4 text-center text-[#64748B]">
                  No investigations recorded yet.
                </td>
              </tr>
            ) : (
              visible.map((inv) => (
                <tr
                  key={inv.id}
                  className={`hover:bg-[#161B22]/60 ${
                    selectedId === inv.id ? "bg-[#00FF88]/5" : ""
                  }`}
                >
                  <td className="py-3 px-4 font-mono tabular-nums text-[#00FF88]">#{inv.id}</td>
                  <td className="py-3 px-4 font-mono uppercase text-[#22D3EE]">{inv.category}</td>
                  <td className="py-3 px-4 font-mono text-white max-w-[200px] truncate">
                    {inv.target}
                  </td>
                  <td className="py-3 px-4 font-mono uppercase">
                    <span
                      className={
                        inv.status === "completed"
                          ? "text-[#00FF88]"
                          : inv.status === "running"
                            ? "text-[#22D3EE]"
                            : "text-[#F59E0B]"
                      }
                    >
                      {inv.status} ({inv.progress_pct}%)
                    </span>
                  </td>
                  <td className="py-3 px-4 text-[#94A3B8] max-w-md truncate">
                    {inv.summary || "—"}
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                    <button
                      type="button"
                      onClick={() => inspectInvestigation(inv.id)}
                      className="px-2.5 py-1 rounded bg-[#0B0E12] border border-[#24303D] hover:border-[#00FF88] text-[#CBD5E1] font-mono cursor-pointer"
                    >
                      Inspect
                    </button>
                    <button
                      type="button"
                      onClick={() => onOpenLinkGraph(inv.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0B0E12] border border-[#24303D] hover:border-[#22D3EE] text-[#22D3EE] font-mono cursor-pointer"
                    >
                      <Network className="w-3 h-3" />
                      <span>Graph</span>
                    </button>
                    {inv.status === "running" && (
                      <button
                        type="button"
                        onClick={() => cancelRunning(inv.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0B0E12] border border-[#EF4444]/40 text-[#FCA5A5] font-mono cursor-pointer"
                      >
                        <XCircle className="w-3 h-3" />
                        <span>Cancel</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {selectedId !== null && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <div className="lg:col-span-2 bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Investigation #{selectedId} Findings ({findings.length})
            </h3>
            <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
              {findings.map((f, idx) => (
                <div
                  key={f.id || idx}
                  className="bg-[#0B0E12] border border-[#1F2730] rounded p-3 text-xs space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-white">{f.finding_title}</span>
                    <span className="font-mono text-[#00FF88] uppercase shrink-0">
                      {f.confidence_level}
                    </span>
                  </div>
                  <div className="text-[#94A3B8]">{f.summary}</div>
                  {f.public_source_url && (
                    <a
                      href={f.public_source_url}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-[#22D3EE] hover:underline font-mono"
                    >
                      <span>{f.public_source_url}</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">Execution Logs</h3>
            <div className="space-y-2 max-h-96 overflow-y-auto font-mono text-[11px]">
              {logs.map((log) => (
                <div key={log.id} className="bg-[#0B0E12] border border-[#1F2730] rounded p-2.5">
                  <div className="flex items-center justify-between text-[#22D3EE]">
                    <span>{log.engine_id}</span>
                    <span className="tabular-nums text-[#64748B]">
                      {Math.round(log.duration_ms)} ms
                    </span>
                  </div>
                  <div className="text-[#CBD5E1] mt-1">{log.message}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

interface ReportsCenterViewProps {
  client: OSINTClient;
  investigations: InvestigationRecord[];
  reports: ReportRecord[];
  onRefresh: () => void;
}

export const ReportsCenterView: React.FC<ReportsCenterViewProps> = ({
  client,
  investigations,
  reports,
  onRefresh,
}) => {
  const [selectedInvId, setSelectedInvId] = useState<number>(investigations[0]?.id || 0);
  const [format, setFormat] = useState<"html" | "json" | "csv" | "txt">("html");
  const [statusMsg, setStatusMsg] = useState("");
  const [busy, setBusy] = useState(false);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetId = selectedInvId || investigations[0]?.id;
    if (!targetId) {
      setStatusMsg("Run an OSINT investigation first before generating a report.");
      return;
    }
    setBusy(true);
    setStatusMsg("");
    try {
      const rec = await client.exportReport(targetId, format);
      setStatusMsg(`Generated report #${rec.id} (${rec.format.toUpperCase()}).`);
      onRefresh();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Failed to generate report.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-[#1F2730] pb-4">
        <h2 className="text-xl font-semibold text-white tracking-tight">OSINT Reports Center</h2>
        <p className="text-sm text-[#94A3B8] mt-1">
          Generate and download HTML, JSON, CSV, and TXT intelligence reports with full source
          attribution and evidence references.
        </p>
      </div>

      <form
        onSubmit={handleGenerate}
        className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 flex flex-wrap items-end gap-4"
      >
        <div className="flex-1 min-w-[240px]">
          <label className="block text-xs font-mono uppercase text-[#94A3B8] mb-1.5">
            Select Investigation
          </label>
          <select
            value={selectedInvId || investigations[0]?.id || ""}
            onChange={(e) => setSelectedInvId(Number(e.target.value))}
            className="w-full bg-[#07090B] border border-[#24303D] rounded px-3 py-2 text-sm font-mono text-white"
          >
            {investigations.length === 0 ? (
              <option value="">No investigations available</option>
            ) : (
              investigations.map((inv) => (
                <option key={inv.id} value={inv.id}>
                  #{inv.id} — [{inv.category.toUpperCase()}] {inv.target} ({inv.status})
                </option>
              ))
            )}
          </select>
        </div>

        <div>
          <label className="block text-xs font-mono uppercase text-[#94A3B8] mb-1.5">
            Output Format
          </label>
          <select
            value={format}
            onChange={(e) => setFormat(e.target.value as "html" | "json" | "csv" | "txt")}
            className="bg-[#07090B] border border-[#24303D] rounded px-3 py-2 text-sm font-mono text-white"
          >
            <option value="html">HTML Report</option>
            <option value="json">JSON Structured</option>
            <option value="csv">CSV Spreadsheet</option>
            <option value="txt">TXT Plaintext</option>
          </select>
        </div>

        <button
          type="submit"
          disabled={busy || investigations.length === 0}
          className="inline-flex items-center gap-2 bg-[#00FF88] hover:bg-[#19FF96] disabled:opacity-50 text-[#05080A] font-semibold text-sm px-5 py-2 rounded cursor-pointer"
        >
          <FileText className="w-4 h-4" />
          <span>{busy ? "Generating..." : "Generate Report"}</span>
        </button>

        {statusMsg && <div className="w-full text-xs font-mono text-[#00FF88]">{statusMsg}</div>}
      </form>

      <div className="overflow-x-auto bg-[#11151A] border border-[#1F2730] rounded-lg">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="bg-[#0B0E12] border-b border-[#1F2730] text-[#94A3B8] font-mono uppercase">
              <th className="py-3 px-4">ID</th>
              <th className="py-3 px-4">Investigation</th>
              <th className="py-3 px-4">Title</th>
              <th className="py-3 px-4">Format</th>
              <th className="py-3 px-4">Created</th>
              <th className="py-3 px-4 text-right">Download</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1F2730]">
            {reports.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-6 px-4 text-center text-[#64748B]">
                  No reports generated yet.
                </td>
              </tr>
            ) : (
              reports.map((rep) => (
                <tr key={rep.id} className="hover:bg-[#161B22]/60">
                  <td className="py-3 px-4 font-mono tabular-nums text-[#00FF88]">#{rep.id}</td>
                  <td className="py-3 px-4 font-mono text-[#22D3EE]">#{rep.investigation_id}</td>
                  <td className="py-3 px-4 text-white">{rep.title}</td>
                  <td className="py-3 px-4 font-mono uppercase text-[#CBD5E1]">{rep.format}</td>
                  <td className="py-3 px-4 font-mono text-[#94A3B8]">
                    {rep.created_at.slice(0, 19).replace("T", " ")}
                  </td>
                  <td className="py-3 px-4 text-right">
                    <button
                      type="button"
                      onClick={() => client.downloadReport(rep)}
                      className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-[#0B0E12] border border-[#24303D] hover:border-[#00FF88] text-[#00FF88] font-mono cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Download</span>
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
