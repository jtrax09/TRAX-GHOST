import React, { useEffect, useState } from "react";
import { AlertCircle, FileCheck2, Hash, Image as ImageIcon, Shield, Upload } from "lucide-react";
import type { OSINTClient } from "../api/osintClient";
import type { EngineInfo, EvidenceRecord, NormalizedFinding } from "../types/osint";

interface ImageForensicsViewProps {
  client: OSINTClient;
  engines: EngineInfo[];
  onRefreshDashboard: () => void;
}

export const ImageForensicsView: React.FC<ImageForensicsViewProps> = ({
  client,
  engines,
  onRefreshDashboard,
}) => {
  const [file, setFile] = useState<File | null>(null);
  const [notes, setNotes] = useState("");
  const [imageUrl, setImageUrl] = useState("");
  const [uploading, setUploading] = useState(false);
  const [urlRunning, setUrlRunning] = useState(false);
  const [error, setError] = useState("");
  const [findings, setFindings] = useState<NormalizedFinding[]>([]);
  const [evidenceList, setEvidenceList] = useState<EvidenceRecord[]>([]);

  const imageEngines = engines.filter((e) =>
    ["exiftool", "google_lens", "tineye", "invid_weverify", "archiveweb"].includes(e.engine_id),
  );

  const loadEvidence = async () => {
    try {
      const list = await client.listEvidence();
      setEvidenceList(list);
    } catch {
      // handled silently if empty
    }
  };

  useEffect(() => {
    void loadEvidence();
  }, []);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    if (!file) {
      setError("Select a local image or document file to hash and inspect.");
      return;
    }
    setUploading(true);
    try {
      const res = await client.uploadEvidence(file, notes);
      setFindings(res.findings);
      await loadEvidence();
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Evidence upload failed.");
    } finally {
      setUploading(false);
    }
  };

  const handleUrlAnalysis = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    if (!imageUrl.trim()) {
      setError("Enter a public image or archive URL.");
      return;
    }
    setUrlRunning(true);
    try {
      const inv = await client.createInvestigation({
        category: "image",
        target: imageUrl.trim(),
        engines: ["google_lens", "tineye", "invid_weverify", "archiveweb"],
        auto_run: false,
      });
      await client.runInvestigation(inv.id, false);
      const res = await client.getInvestigationResults(inv.id);
      setFindings(res.findings);
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Image URL analysis failed.");
    } finally {
      setUrlRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-[#1F2730] pb-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">
            Image & Digital Forensics Intelligence
          </h2>
          <p className="text-sm text-[#94A3B8] mt-1">
            ExifTool / Pillow metadata extraction, SHA-256/SHA-512 integrity hashing, Google Lens,
            TinEye, InVID-WeVerify & ArchiveWeb.page verification.
          </p>
        </div>
        <div className="text-xs font-mono text-[#F59E0B] bg-[#F59E0B]/10 border border-[#F59E0B]/25 rounded px-3 py-1.5 max-w-md">
          GPS metadata is redacted in standard reports. Do not infer identity or location without authorization.
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <form
          onSubmit={handleUpload}
          className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-4"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Upload className="w-4 h-4 text-[#00FF88]" />
            <span>Local Evidence Upload & Metadata Extraction</span>
          </div>
          <div>
            <label className="block text-xs font-mono uppercase text-[#94A3B8] mb-1.5">
              Select Image / Document (Max 25 MB)
            </label>
            <input
              type="file"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
              className="w-full text-xs font-mono text-[#CBD5E1] file:mr-3 file:py-2 file:px-3 file:rounded file:border file:border-[#24303D] file:bg-[#0B0E12] file:text-[#00FF88] hover:file:border-[#00FF88] cursor-pointer"
            />
          </div>
          <div>
            <label className="block text-xs font-mono uppercase text-[#94A3B8] mb-1.5">
              Chain-of-Custody Investigation Notes
            </label>
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Source context, authorization reference..."
              className="w-full bg-[#07090B] border border-[#24303D] rounded-md px-3 py-2 text-sm text-white placeholder-[#475569] focus:outline-none focus:border-[#00FF88]"
            />
          </div>
          <button
            type="submit"
            disabled={uploading}
            className="inline-flex items-center gap-2 bg-[#00FF88] hover:bg-[#19FF96] disabled:opacity-50 text-[#05080A] font-semibold text-sm px-4 py-2 rounded-md cursor-pointer"
          >
            <Hash className="w-4 h-4" />
            <span>{uploading ? "Extracting & Hashing..." : "Extract Metadata & Preserve"}</span>
          </button>
        </form>

        <form
          onSubmit={handleUrlAnalysis}
          className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-4"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <ImageIcon className="w-4 h-4 text-[#22D3EE]" />
            <span>Reverse Image & Verification Workflow (URL)</span>
          </div>
          <div>
            <label className="block text-xs font-mono uppercase text-[#94A3B8] mb-1.5">
              Public Image or Web Page URL
            </label>
            <input
              type="url"
              value={imageUrl}
              onChange={(e) => setImageUrl(e.target.value)}
              placeholder="https://example.org/evidence.jpg"
              className="w-full bg-[#07090B] border border-[#24303D] rounded-md px-3 py-2 text-sm font-mono text-white placeholder-[#475569] focus:outline-none focus:border-[#00FF88]"
            />
          </div>
          <div className="grid grid-cols-2 gap-2 text-[11px] font-mono text-[#94A3B8]">
            {imageEngines.map((eng) => (
              <div
                key={eng.engine_id}
                className="bg-[#0B0E12] border border-[#1F2730] rounded px-2.5 py-1.5 flex items-center justify-between"
              >
                <span className="truncate">{eng.name}</span>
                <span
                  className={
                    eng.status === "ready" ? "text-[#00FF88]" : "text-[#F59E0B]"
                  }
                >
                  {eng.status === "ready" ? "READY" : "KEY/DEP"}
                </span>
              </div>
            ))}
          </div>
          <button
            type="submit"
            disabled={urlRunning}
            className="inline-flex items-center gap-2 bg-[#161B22] hover:border-[#00FF88] border border-[#24303D] text-white font-medium text-sm px-4 py-2 rounded-md cursor-pointer"
          >
            <Shield className="w-4 h-4 text-[#00FF88]" />
            <span>{urlRunning ? "Running Verification..." : "Run URL Verification Workflow"}</span>
          </button>
        </form>
      </div>

      {error && (
        <div className="flex items-center gap-2 text-xs text-[#FCA5A5] bg-[#EF4444]/10 border border-[#EF4444]/30 rounded px-3 py-2">
          <AlertCircle className="w-4 h-4 shrink-0 text-[#EF4444]" />
          <span>{error}</span>
        </div>
      )}

      {findings.length > 0 && (
        <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">Forensic Findings</h3>
          <div className="space-y-3">
            {findings.map((f, idx) => (
              <div
                key={f.id || idx}
                className="bg-[#0B0E12] border border-[#1F2730] rounded-md p-3.5 text-xs space-y-1.5"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-white">{f.finding_title}</span>
                  <span className="font-mono text-[#00FF88] uppercase">
                    {f.verification_status}
                  </span>
                </div>
                <div className="text-[#94A3B8]">{f.summary}</div>
                {f.evidence_reference && (
                  <div className="font-mono text-[#22D3EE]">Ref: {f.evidence_reference}</div>
                )}
                {f.error_or_limitation && (
                  <div className="text-[#F59E0B]">{f.error_or_limitation}</div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <FileCheck2 className="w-4 h-4 text-[#00FF88]" />
            <span>Preserved Evidence Integrity Log</span>
          </h3>
          <span className="text-xs font-mono text-[#64748B] tabular-nums">
            {evidenceList.length} item(s)
          </span>
        </div>
        {evidenceList.length === 0 ? (
          <p className="text-xs text-[#64748B]">
            No evidence files hashed yet. Upload an image above to record SHA-256 / SHA-512 integrity hashes.
          </p>
        ) : (
          <div className="overflow-x-auto border border-[#1F2730] rounded-md">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="bg-[#0B0E12] border-b border-[#1F2730] text-[#94A3B8] font-mono uppercase">
                  <th className="py-2 px-3">Ref</th>
                  <th className="py-2 px-3">Filename</th>
                  <th className="py-2 px-3">SHA-256</th>
                  <th className="py-2 px-3">Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1F2730]">
                {evidenceList.map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2 px-3 font-mono text-[#00FF88]">{ev.evidence_ref}</td>
                    <td className="py-2 px-3 text-white">{ev.file_name}</td>
                    <td className="py-2 px-3 font-mono text-[#94A3B8] break-all">{ev.sha256}</td>
                    <td className="py-2 px-3 text-[#CBD5E1]">{ev.notes || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
