import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  CheckSquare,
  Download,
  ExternalLink,
  Play,
  Square,
  XCircle,
} from "lucide-react";
import type { OSINTClient } from "../api/osintClient";
import type {
  EngineInfo,
  InvestigationRecord,
  NormalizedFinding,
  ProgressEvent,
} from "../types/osint";

interface CategoryInvestigationViewProps {
  client: OSINTClient;
  category: string;
  title: string;
  description: string;
  targetLabel: string;
  targetPlaceholder: string;
  policyNotice: string;
  engines: EngineInfo[];
  onCompleted?: () => void;
}

const STATUS_STYLE: Record<string, string> = {
  ready: "text-[#00FF88]",
  missing_dependency: "text-[#F59E0B]",
  api_key_required: "text-[#22D3EE]",
  disabled: "text-[#64748B]",
  error: "text-[#EF4444]",
};

export const CategoryInvestigationView: React.FC<CategoryInvestigationViewProps> = ({
  client,
  category,
  title,
  description,
  targetLabel,
  targetPlaceholder,
  policyNotice,
  engines,
  onCompleted,
}) => {
  const categoryEngines = useMemo(() => {
    const mapping: Record<string, string[]> = {
      username: ["sherlock", "maigret", "whatsmyname", "blackbird", "social_analyzer"],
      domain: ["theharvester", "amass", "subfinder", "dnsx", "crtsh", "icann_lookup", "whois"],
      email: ["hibp", "holehe", "epieos", "ghunt"],
      website: ["virustotal", "urlscan", "wayback", "dnsdumpster", "securitytrails", "urlhaus"],
      ip: ["shodan", "censys", "greynoise", "ripestat", "ipinfo", "dnsviz"],
      dns: ["dnsx", "dnsviz", "crtsh"],
    };
    const ids = mapping[category] || [];
    if (ids.length === 0) return engines.filter((e) => e.category === category);
    return ids
      .map((id) => engines.find((e) => e.engine_id === id))
      .filter((e): e is EngineInfo => Boolean(e));
  }, [engines, category]);

  const [target, setTarget] = useState("");
  const [scope, setScope] = useState("authorized");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [activeInv, setActiveInv] = useState<InvestigationRecord | null>(null);
  const [findings, setFindings] = useState<NormalizedFinding[]>([]);
  const [progressMsg, setProgressMsg] = useState("");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [exportStatus, setExportStatus] = useState("");
  const unsubRef = useRef<(() => void) | null>(null);
  const pollRef = useRef<number | null>(null);

  useEffect(() => {
    if (categoryEngines.length > 0 && selectedIds.length === 0) {
      const readyOnes = categoryEngines
        .filter((e) => e.status === "ready")
        .map((e) => e.engine_id);
      setSelectedIds(
        readyOnes.length > 0 ? readyOnes : categoryEngines.map((e) => e.engine_id),
      );
    }
  }, [categoryEngines]);

  useEffect(() => {
    return () => {
      unsubRef.current?.();
      if (pollRef.current !== null) window.clearInterval(pollRef.current);
    };
  }, []);

  const toggleEngine = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const fetchResults = async (invId: number) => {
    const res = await client.getInvestigationResults(invId);
    setActiveInv(res.investigation);
    setFindings(res.findings);
    if (["completed", "failed", "cancelled"].includes(res.investigation.status)) {
      setRunning(false);
      unsubRef.current?.();
      if (pollRef.current !== null) {
        window.clearInterval(pollRef.current);
        pollRef.current = null;
      }
      onCompleted?.();
    }
  };

  const handleLaunch = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setExportStatus("");
    if (!target.trim()) {
      setError("Enter a valid target before launching.");
      return;
    }
    if (selectedIds.length === 0) {
      setError("Select at least one OSINT engine.");
      return;
    }

    unsubRef.current?.();
    if (pollRef.current !== null) window.clearInterval(pollRef.current);

    setRunning(true);
    setFindings([]);
    setProgressMsg("Initializing investigation...");

    try {
      const inv = await client.createInvestigation({
        category,
        target: target.trim(),
        engines: selectedIds,
        authorized_scope: scope.trim() || "authorized",
        auto_run: true,
      });
      setActiveInv(inv);

      unsubRef.current = client.subscribeProgress(inv.id, (ev: ProgressEvent) => {
        setProgressMsg(ev.message);
        setActiveInv((prev) =>
          prev
            ? {
                ...prev,
                status: ev.status as InvestigationRecord["status"],
                progress_pct: ev.progress_pct,
              }
            : prev,
        );
        if (["completed", "failed", "cancelled"].includes(ev.status)) {
          void fetchResults(inv.id);
        }
      });

      pollRef.current = window.setInterval(() => {
        void fetchResults(inv.id);
      }, 1500);
    } catch (err) {
      setRunning(false);
      setError(err instanceof Error ? err.message : "Failed to start investigation.");
    }
  };

  const handleCancel = async () => {
    if (!activeInv) return;
    try {
      await client.cancelInvestigation(activeInv.id);
      await fetchResults(activeInv.id);
      setProgressMsg("Investigation cancelled by operator.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to cancel.");
    }
  };

  const handleExport = async (fmt: "html" | "json" | "csv" | "txt") => {
    if (!activeInv) return;
    setExportStatus(`Generating ${fmt.toUpperCase()} report...`);
    try {
      const rec = await client.exportReport(activeInv.id, fmt);
      await client.downloadReport(rec);
      setExportStatus(`Exported ${fmt.toUpperCase()} report (#${rec.id}).`);
    } catch (err) {
      setExportStatus(err instanceof Error ? err.message : "Export failed.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-[#1F2730] pb-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">{title}</h2>
          <p className="text-sm text-[#94A3B8] mt-1">{description}</p>
        </div>
        <div className="text-xs font-mono text-[#F59E0B] bg-[#F59E0B]/10 border border-[#F59E0B]/25 rounded px-3 py-1.5 max-w-md">
          {policyNotice}
        </div>
      </div>

      <form
        onSubmit={handleLaunch}
        className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-5"
      >
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="md:col-span-2">
            <label className="block text-xs font-mono uppercase tracking-wider text-[#94A3B8] mb-1.5">
              {targetLabel}
            </label>
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={targetPlaceholder}
              className="w-full bg-[#07090B] border border-[#24303D] rounded-md px-3.5 py-2.5 text-sm font-mono text-white placeholder-[#475569] focus:outline-none focus:border-[#00FF88]"
            />
          </div>
          <div>
            <label className="block text-xs font-mono uppercase tracking-wider text-[#94A3B8] mb-1.5">
              Authorization Scope
            </label>
            <input
              type="text"
              value={scope}
              onChange={(e) => setScope(e.target.value)}
              className="w-full bg-[#07090B] border border-[#24303D] rounded-md px-3.5 py-2.5 text-sm font-mono text-white focus:outline-none focus:border-[#00FF88]"
            />
          </div>
        </div>

        <div>
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-mono uppercase tracking-wider text-[#94A3B8]">
              Select OSINT Engines ({selectedIds.length}/{categoryEngines.length})
            </span>
            <div className="flex items-center gap-3 text-xs font-mono">
              <button
                type="button"
                onClick={() => setSelectedIds(categoryEngines.map((e) => e.engine_id))}
                className="text-[#22D3EE] hover:underline cursor-pointer"
              >
                Select All
              </button>
              <button
                type="button"
                onClick={() => setSelectedIds([])}
                className="text-[#94A3B8] hover:underline cursor-pointer"
              >
                Clear
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {categoryEngines.map((eng) => {
              const checked = selectedIds.includes(eng.engine_id);
              return (
                <button
                  key={eng.engine_id}
                  type="button"
                  onClick={() => toggleEngine(eng.engine_id)}
                  className={`text-left p-3 rounded-md border transition-colors cursor-pointer ${
                    checked
                      ? "bg-[#00FF88]/5 border-[#00FF88]/50"
                      : "bg-[#0B0E12] border-[#1F2730] hover:border-[#2E3A48]"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      {checked ? (
                        <CheckSquare className="w-4 h-4 text-[#00FF88] shrink-0" />
                      ) : (
                        <Square className="w-4 h-4 text-[#475569] shrink-0" />
                      )}
                      <span className="text-sm font-medium text-white truncate">{eng.name}</span>
                    </div>
                    <span
                      className={`text-[10px] font-mono uppercase shrink-0 ${
                        STATUS_STYLE[eng.status] || "text-[#94A3B8]"
                      }`}
                    >
                      {eng.status.replace(/_/g, " ")}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-[#64748B] mt-1 truncate">
                    {eng.license_name}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 text-xs text-[#FCA5A5] bg-[#EF4444]/10 border border-[#EF4444]/30 rounded px-3 py-2">
            <AlertCircle className="w-4 h-4 shrink-0 text-[#EF4444]" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
          <div className="flex items-center gap-3">
            <button
              type="submit"
              disabled={running}
              className="inline-flex items-center gap-2 bg-[#00FF88] hover:bg-[#19FF96] disabled:opacity-50 text-[#05080A] font-semibold text-sm px-5 py-2.5 rounded-md cursor-pointer transition-colors"
            >
              <Play className="w-4 h-4" />
              <span>{running ? "Executing Investigation..." : "Run Combined Investigation"}</span>
            </button>
            {running && (
              <button
                type="button"
                onClick={handleCancel}
                className="inline-flex items-center gap-1.5 bg-[#1A2029] hover:bg-[#232B36] border border-[#EF4444]/40 text-[#FCA5A5] text-sm px-4 py-2.5 rounded-md cursor-pointer"
              >
                <XCircle className="w-4 h-4" />
                <span>Cancel</span>
              </button>
            )}
          </div>

          {activeInv && !running && (
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono text-[#64748B]">EXPORT:</span>
              {(["html", "json", "csv", "txt"] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => handleExport(fmt)}
                  className="inline-flex items-center gap-1 text-xs font-mono uppercase bg-[#0B0E12] hover:border-[#00FF88] border border-[#24303D] text-[#CBD5E1] px-2.5 py-1.5 rounded cursor-pointer"
                >
                  <Download className="w-3 h-3" />
                  <span>{fmt}</span>
                </button>
              ))}
            </div>
          )}
        </div>
        {exportStatus && (
          <div className="text-xs font-mono text-[#00FF88]">{exportStatus}</div>
        )}
      </form>

      {activeInv && (
        <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              {running && <span className="w-2 h-2 rounded-full bg-[#00FF88] animate-pulse" />}
              <div>
                <div className="text-sm font-semibold text-white">
                  Investigation #{activeInv.id} — {activeInv.target}
                </div>
                <div className="text-xs font-mono text-[#94A3B8] mt-0.5">
                  {progressMsg || activeInv.summary || `Status: ${activeInv.status}`}
                </div>
              </div>
            </div>
            <div className="text-sm font-mono tabular-nums text-[#00FF88]">
              {activeInv.progress_pct}%
            </div>
          </div>

          <div className="w-full h-1.5 bg-[#07090B] rounded overflow-hidden">
            <div
              className="h-full bg-[#00FF88] transition-all duration-300"
              style={{ width: `${activeInv.progress_pct}%` }}
            />
          </div>

          {findings.length > 0 && (
            <div className="overflow-x-auto border border-[#1F2730] rounded-md">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-[#0B0E12] border-b border-[#1F2730] text-[#94A3B8] font-mono uppercase">
                    <th className="py-2.5 px-3">Source(s)</th>
                    <th className="py-2.5 px-3">Finding</th>
                    <th className="py-2.5 px-3">Verification</th>
                    <th className="py-2.5 px-3">Confidence</th>
                    <th className="py-2.5 px-3">Reference / Notes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2730]">
                  {findings.map((f, idx) => (
                    <tr key={f.id || idx} className="hover:bg-[#161B22]/60 align-top">
                      <td className="py-2.5 px-3 font-mono text-[#22D3EE] whitespace-nowrap">
                        {(f.sources && f.sources.length > 0 ? f.sources : [f.engine_name]).join(", ")}
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="text-white font-medium">{f.finding_title}</div>
                        {f.summary && (
                          <div className="text-[#94A3B8] mt-0.5 max-w-xl break-words">
                            {f.summary}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono uppercase whitespace-nowrap text-[#CBD5E1]">
                        {f.verification_status.replace(/_/g, " ")}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap">
                        <span
                          className={
                            f.confidence_level === "high"
                              ? "text-[#00FF88]"
                              : f.confidence_level === "medium"
                                ? "text-[#22D3EE]"
                                : "text-[#94A3B8]"
                          }
                        >
                          {f.confidence_level.toUpperCase()} ({Math.round(f.confidence_score * 100)}%)
                        </span>
                      </td>
                      <td className="py-2.5 px-3 max-w-xs break-all">
                        {f.public_source_url && (
                          <a
                            href={f.public_source_url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-[#00FF88] hover:underline font-mono"
                          >
                            <span>Source</span>
                            <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                        {f.error_or_limitation && (
                          <div className="text-[#F59E0B] mt-0.5">{f.error_or_limitation}</div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
