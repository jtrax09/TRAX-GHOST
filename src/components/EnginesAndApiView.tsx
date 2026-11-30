import React, { useMemo, useState } from "react";
import {
  CheckCircle2,
  Cpu,
  ExternalLink,
  Eye,
  EyeOff,
  FlaskConical,
  KeyRound,
  Save,
} from "lucide-react";
import type { OSINTClient } from "../api/osintClient";
import type { APISettingRecord, EngineInfo } from "../types/osint";

interface EngineManagerViewProps {
  client: OSINTClient;
  engines: EngineInfo[];
  onRefresh: () => void;
}

export const EngineManagerView: React.FC<EngineManagerViewProps> = ({
  client,
  engines,
  onRefresh,
}) => {
  const [filterCat, setFilterCat] = useState("all");
  const [filterStatus, setFilterStatus] = useState("all");
  const [testResults, setTestResults] = useState<
    Record<string, { available: boolean; status: string; details: string }>
  >({});
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testError, setTestError] = useState("");

  const categories = useMemo(
    () => ["all", ...Array.from(new Set(engines.map((e) => e.category)))],
    [engines],
  );

  const filtered = useMemo(
    () =>
      engines.filter((e) => {
        if (filterCat !== "all" && e.category !== filterCat) return false;
        if (filterStatus !== "all" && e.status !== filterStatus) return false;
        return true;
      }),
    [engines, filterCat, filterStatus],
  );

  const handleTest = async (engineId: string) => {
    setTestingId(engineId);
    setTestError("");
    try {
      const res = await client.testEngine(engineId);
      setTestResults((prev) => ({
        ...prev,
        [engineId]: {
          available: res.available,
          status: res.status,
          details: res.details,
        },
      }));
      onRefresh();
    } catch (err) {
      setTestError(err instanceof Error ? err.message : "Failed to test engine.");
    } finally {
      setTestingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-[#1F2730] pb-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">
            Third-Party OSINT Engine Manager
          </h2>
          <p className="text-sm text-[#94A3B8] mt-1">
            Real dependency checks, binary versions, API prerequisites, upstream licenses, and
            official install commands across all {engines.length} integrations.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={filterCat}
            onChange={(e) => setFilterCat(e.target.value)}
            className="bg-[#11151A] border border-[#24303D] rounded px-3 py-1.5 text-xs font-mono text-white"
          >
            {categories.map((c) => (
              <option key={c} value={c}>
                Category: {c.toUpperCase()}
              </option>
            ))}
          </select>
          <select
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
            className="bg-[#11151A] border border-[#24303D] rounded px-3 py-1.5 text-xs font-mono text-white"
          >
            <option value="all">Status: ALL</option>
            <option value="ready">READY</option>
            <option value="missing_dependency">MISSING DEPENDENCY</option>
            <option value="api_key_required">API KEY REQUIRED</option>
          </select>
        </div>
      </div>

      {testError && (
        <div className="bg-[#EF4444]/10 border border-[#EF4444]/30 rounded px-3 py-2 text-xs text-[#FCA5A5]">
          {testError}
        </div>
      )}

      <div className="overflow-x-auto bg-[#11151A] border border-[#1F2730] rounded-lg">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="bg-[#0B0E12] border-b border-[#1F2730] text-[#94A3B8] font-mono uppercase">
              <th className="py-3 px-4">Engine</th>
              <th className="py-3 px-4">Category</th>
              <th className="py-3 px-4">Status</th>
              <th className="py-3 px-4">Version / License</th>
              <th className="py-3 px-4">Official Install / Notes</th>
              <th className="py-3 px-4 text-right">Verify</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1F2730]">
            {filtered.map((eng) => {
              const tested = testResults[eng.engine_id];
              return (
                <tr key={eng.engine_id} className="hover:bg-[#161B22]/60 align-top">
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-2 text-white font-medium">
                      <Cpu className="w-3.5 h-3.5 text-[#00FF88] shrink-0" />
                      <span>{eng.name}</span>
                    </div>
                    <a
                      href={eng.official_repo}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-[11px] font-mono text-[#64748B] hover:text-[#22D3EE] mt-1"
                    >
                      <span>{eng.official_repo}</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  </td>
                  <td className="py-3 px-4 font-mono uppercase text-[#CBD5E1]">{eng.category}</td>
                  <td className="py-3 px-4 font-mono uppercase whitespace-nowrap">
                    <span
                      className={
                        eng.status === "ready"
                          ? "text-[#00FF88]"
                          : eng.status === "api_key_required"
                            ? "text-[#22D3EE]"
                            : "text-[#F59E0B]"
                      }
                    >
                      {eng.status.replace(/_/g, " ")}
                    </span>
                  </td>
                  <td className="py-3 px-4 font-mono">
                    <div className="text-[#CBD5E1]">{eng.version || "Not installed"}</div>
                    <div className="text-[11px] text-[#64748B] mt-0.5">{eng.license_name}</div>
                  </td>
                  <td className="py-3 px-4 max-w-sm">
                    <div className="font-mono text-[11px] text-[#94A3B8] break-words">
                      {eng.install_instructions}
                    </div>
                    {tested && (
                      <div
                        className={`mt-1.5 text-[11px] font-mono ${
                          tested.available ? "text-[#00FF88]" : "text-[#F59E0B]"
                        }`}
                      >
                        Test: {tested.details}
                      </div>
                    )}
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <button
                      type="button"
                      disabled={testingId === eng.engine_id}
                      onClick={() => handleTest(eng.engine_id)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#0B0E12] border border-[#24303D] hover:border-[#00FF88] text-[#CBD5E1] font-mono text-[11px] cursor-pointer"
                    >
                      <FlaskConical className="w-3 h-3 text-[#00FF88]" />
                      <span>{testingId === eng.engine_id ? "Testing..." : "Test Engine"}</span>
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};

interface ApiSettingsViewProps {
  client: OSINTClient;
  settings: APISettingRecord[];
  onRefresh: () => void;
}

export const ApiSettingsView: React.FC<ApiSettingsViewProps> = ({
  client,
  settings,
  onRefresh,
}) => {
  const [draftKeys, setDraftKeys] = useState<Record<string, string>>({});
  const [draftRpm, setDraftRpm] = useState<Record<string, number>>({});
  const [draftTimeout, setDraftTimeout] = useState<Record<string, number>>({});
  const [savedMsg, setSavedMsg] = useState<Record<string, string>>({});
  const [saveErr, setSaveErr] = useState<Record<string, string>>({});
  const [revealedKeys, setRevealedKeys] = useState<Record<string, boolean>>({});

  const handleSave = async (item: APISettingRecord, overrideEnabled?: boolean) => {
    const newKey = draftKeys[item.provider];
    const rpm = draftRpm[item.provider] ?? item.rate_limit_rpm;
    const timeout = draftTimeout[item.provider] ?? item.timeout_seconds;
    setSaveErr((prev) => ({ ...prev, [item.provider]: "" }));
    try {
      await client.updateApiSetting(item.provider, {
        ...(newKey !== undefined ? { api_key: newKey } : {}),
        enabled: overrideEnabled !== undefined ? overrideEnabled : item.enabled,
        rate_limit_rpm: rpm,
        timeout_seconds: timeout,
      });
      setDraftKeys((prev) => {
        const next = { ...prev };
        delete next[item.provider];
        return next;
      });
      setSavedMsg((prev) => ({ ...prev, [item.provider]: "Saved to encrypted vault" }));
      onRefresh();
    } catch (err) {
      setSaveErr((prev) => ({
        ...prev,
        [item.provider]: err instanceof Error ? err.message : "Failed to save API configuration.",
      }));
    }
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-[#1F2730] pb-4">
        <h2 className="text-xl font-semibold text-white tracking-tight">API Configuration Vault</h2>
        <p className="text-sm text-[#94A3B8] mt-1">
          Configure official API keys, per-provider rate limits, and timeouts. Secrets are
          Fernet-encrypted at rest in SQLite and never returned in plaintext.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {settings.map((item) => (
          <div
            key={item.provider}
            className="bg-[#11151A] border border-[#1F2730] rounded-lg p-4 space-y-3"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <KeyRound className="w-4 h-4 text-[#00FF88] shrink-0" />
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-semibold text-white uppercase font-mono">
                      {item.provider}
                    </span>
                    {item.signup_url && (
                      <a
                        href={item.signup_url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-[10px] font-mono text-[#22D3EE] hover:underline"
                      >
                        <span>Get Key</span>
                        <ExternalLink className="w-2.5 h-2.5" />
                      </a>
                    )}
                  </div>
                  <div className="text-[11px] font-mono text-[#64748B] truncate">
                    {item.env_var_name}
                    {item.tier_note ? ` · ${item.tier_note}` : ""}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-3 shrink-0">
                <span
                  className={`text-[11px] font-mono uppercase ${
                    item.configured ? "text-[#00FF88]" : "text-[#F59E0B]"
                  }`}
                >
                  {item.configured ? `CONFIGURED (${item.key_hint || item.source})` : "NOT SET"}
                </span>
                <button
                  type="button"
                  onClick={() => handleSave(item, !item.enabled)}
                  className={`text-[11px] font-mono px-2 py-1 rounded border cursor-pointer ${
                    item.enabled
                      ? "bg-[#00FF88]/10 border-[#00FF88]/40 text-[#00FF88]"
                      : "bg-[#0B0E12] border-[#24303D] text-[#64748B]"
                  }`}
                >
                  {item.enabled ? "ENABLED" : "DISABLED"}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div className="sm:col-span-3 relative">
                <input
                  type={revealedKeys[item.provider] ? "text" : "password"}
                  value={draftKeys[item.provider] ?? ""}
                  onChange={(e) =>
                    setDraftKeys((prev) => ({ ...prev, [item.provider]: e.target.value }))
                  }
                  placeholder={
                    item.configured
                      ? `Stored (${item.key_hint}) — enter new key to replace`
                      : `Enter ${item.env_var_name}`
                  }
                  className="w-full bg-[#07090B] border border-[#24303D] rounded pl-3 pr-10 py-2 text-xs font-mono text-white placeholder-[#475569] focus:outline-none focus:border-[#00FF88]"
                />
                <button
                  type="button"
                  onClick={() =>
                    setRevealedKeys((prev) => ({
                      ...prev,
                      [item.provider]: !prev[item.provider],
                    }))
                  }
                  aria-label={
                    revealedKeys[item.provider]
                      ? `Hide ${item.provider} key`
                      : `Show ${item.provider} key`
                  }
                  aria-pressed={Boolean(revealedKeys[item.provider])}
                  title={revealedKeys[item.provider] ? "Hide key" : "Show key"}
                  className="absolute inset-y-0 right-0 flex items-center px-2.5 text-[#64748B] hover:text-[#00FF88] transition-colors cursor-pointer"
                >
                  {revealedKeys[item.provider] ? (
                    <EyeOff className="w-3.5 h-3.5" />
                  ) : (
                    <Eye className="w-3.5 h-3.5" />
                  )}
                </button>
              </div>

              <div>
                <label className="block text-[10px] font-mono text-[#64748B] uppercase mb-1">
                  Rate Limit (RPM)
                </label>
                <input
                  type="number"
                  min={1}
                  max={600}
                  value={draftRpm[item.provider] ?? item.rate_limit_rpm}
                  onChange={(e) =>
                    setDraftRpm((prev) => ({
                      ...prev,
                      [item.provider]: Number(e.target.value) || 10,
                    }))
                  }
                  className="w-full bg-[#07090B] border border-[#24303D] rounded px-2.5 py-1.5 text-xs font-mono text-white"
                />
              </div>

              <div>
                <label className="block text-[10px] font-mono text-[#64748B] uppercase mb-1">
                  Timeout (sec)
                </label>
                <input
                  type="number"
                  min={1}
                  max={60}
                  step={1}
                  value={draftTimeout[item.provider] ?? item.timeout_seconds}
                  onChange={(e) =>
                    setDraftTimeout((prev) => ({
                      ...prev,
                      [item.provider]: Number(e.target.value) || 10,
                    }))
                  }
                  className="w-full bg-[#07090B] border border-[#24303D] rounded px-2.5 py-1.5 text-xs font-mono text-white"
                />
              </div>

              <div className="flex items-end">
                <button
                  type="button"
                  onClick={() => handleSave(item)}
                  className="w-full inline-flex items-center justify-center gap-1.5 bg-[#161B22] hover:border-[#00FF88] border border-[#24303D] text-white text-xs font-medium py-1.5 px-3 rounded cursor-pointer"
                >
                  <Save className="w-3.5 h-3.5 text-[#00FF88]" />
                  <span>Save</span>
                </button>
              </div>
            </div>

            {savedMsg[item.provider] && (
              <div className="flex items-center gap-1.5 text-[11px] font-mono text-[#00FF88]">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>{savedMsg[item.provider]}</span>
              </div>
            )}
            {saveErr[item.provider] && (
              <div className="text-[11px] font-mono text-[#FCA5A5]">
                {saveErr[item.provider]}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};
