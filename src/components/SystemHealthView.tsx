import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Cpu,
  HardDrive,
  MemoryStick,
  Network,
  Pause,
  Play,
  RefreshCw,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { OSINTClient } from "../api/osintClient";
import type { SystemHealthResponse } from "../types/osint";

interface SystemHealthViewProps {
  client: OSINTClient;
}

type WindowSize = "1m" | "3m" | "all";

const WINDOW_LIMITS: Record<WindowSize, number> = {
  "1m": 40,
  "3m": 120,
  all: 300,
};

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(value)} B` : `${value.toFixed(1)} ${units[idx]}`;
}

function formatRate(kbps: number): string {
  if (!Number.isFinite(kbps) || kbps < 0) return "0.0 KB/s";
  if (kbps >= 1024) return `${(kbps / 1024).toFixed(2)} MB/s`;
  return `${kbps.toFixed(1)} KB/s`;
}

function formatUptime(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  return `${hours}h ${mins}m ${secs}s`;
}

interface ChartTooltipProps {
  active?: boolean;
  payload?: Array<{
    name?: string;
    value?: number | string;
    color?: string;
    dataKey?: string;
  }>;
  label?: string;
  unit?: string;
}

const TelemetryTooltip: React.FC<ChartTooltipProps> = ({ active, payload, label, unit = "" }) => {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="bg-[#0B0E12] border border-[#24303D] rounded px-3 py-2 text-xs font-mono shadow-lg">
      <div className="text-[#94A3B8] mb-1.5 border-b border-[#1F2730] pb-1">{label}</div>
      <div className="space-y-1">
        {payload.map((entry) => (
          <div key={String(entry.dataKey || entry.name)} className="flex items-center justify-between gap-4">
            <span className="text-[#CBD5E1]" style={{ color: entry.color }}>
              {entry.name}
            </span>
            <span className="text-white tabular-nums font-medium">
              {typeof entry.value === "number" ? entry.value.toFixed(1) : entry.value}
              {unit}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
};

export const SystemHealthView: React.FC<SystemHealthViewProps> = ({ client }) => {
  const [windowSize, setWindowSize] = useState<WindowSize>("3m");
  const [live, setLive] = useState(true);
  const [data, setData] = useState<SystemHealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchHealth = useCallback(async () => {
    try {
      const res = await client.getSystemHealth(WINDOW_LIMITS[windowSize]);
      setData(res);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to collect system health metrics.");
    } finally {
      setLoading(false);
    }
  }, [client, windowSize]);

  useEffect(() => {
    void fetchHealth();
  }, [fetchHealth]);

  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => {
      void fetchHealth();
    }, 1500);
    return () => window.clearInterval(timer);
  }, [live, fetchHealth]);

  const current = data?.current;
  const history = data?.history ?? [];

  const coreData = useMemo(() => {
    if (!current?.cpu_per_core) return [];
    return current.cpu_per_core.map((usage, index) => ({
      core: `C${index}`,
      usage,
    }));
  }, [current]);

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="border-b border-[#1F2730] pb-4">
          <h2 className="text-xl font-semibold text-white tracking-tight">System Health Telemetry</h2>
          <p className="text-sm text-[#94A3B8] mt-1">
            Collecting real-time host CPU, memory, and network performance samples...
          </p>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {[0, 1, 2, 3].map((idx) => (
            <div
              key={idx}
              className="h-28 bg-[#11151A] border border-[#1F2730] rounded-lg animate-pulse"
            />
          ))}
        </div>
        <div className="h-80 bg-[#11151A] border border-[#1F2730] rounded-lg animate-pulse" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-[#1F2730] pb-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">System Health Telemetry</h2>
          <p className="text-sm text-[#94A3B8] mt-1">
            Real-time host CPU, memory, and network throughput with rolling historical telemetry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="flex items-center gap-1 p-1 bg-[#0B0E12] border border-[#1F2730] rounded-md">
            {(
              [
                ["1m", "1 Min"],
                ["3m", "3 Min"],
                ["all", "All (7.5m)"],
              ] as Array<[WindowSize, string]>
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setWindowSize(key)}
                className={`px-2.5 py-1 text-xs font-mono rounded transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  windowSize === key
                    ? "bg-[#00FF88]/15 text-[#00FF88] border border-[#00FF88]/30"
                    : "text-[#94A3B8] hover:text-white border border-transparent"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setLive((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono border transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              live
                ? "bg-[#00FF88]/10 border-[#00FF88]/40 text-[#00FF88]"
                : "bg-[#11151A] border-[#24303D] text-[#CBD5E1] hover:border-[#00FF88]"
            }`}
          >
            {live ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{live ? "Live (1.5s)" : "Paused"}</span>
          </button>

          <button
            type="button"
            onClick={() => void fetchHealth()}
            className="inline-flex items-center gap-1.5 bg-[#11151A] border border-[#24303D] hover:border-[#00FF88] px-3 py-1.5 rounded text-xs font-mono text-[#CBD5E1] cursor-pointer whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Sample Now</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-[#EF4444]/10 border border-[#EF4444]/30 rounded px-3.5 py-2.5 text-xs text-[#FCA5A5]">
          {error}
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-4">
          <div className="flex items-center justify-between text-xs font-mono text-[#94A3B8]">
            <span>CPU Utilization</span>
            <Cpu className="w-4 h-4 text-[#00FF88]" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-[#00FF88]">
              {(current?.cpu_percent ?? 0).toFixed(1)}%
            </span>
            <span className="text-xs font-mono text-[#64748B] tabular-nums">
              {current?.cpu_cores_count ?? 1} cores
            </span>
          </div>
          <div className="text-[11px] font-mono text-[#64748B] mt-2 tabular-nums">
            Load avg: {current?.load_avg?.join(" · ") ?? "0.0 · 0.0 · 0.0"}
          </div>
        </div>

        <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-4">
          <div className="flex items-center justify-between text-xs font-mono text-[#94A3B8]">
            <span>Memory Usage</span>
            <MemoryStick className="w-4 h-4 text-[#22D3EE]" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-[#22D3EE]">
              {(current?.ram_percent ?? 0).toFixed(1)}%
            </span>
            <span className="text-xs font-mono text-[#64748B] tabular-nums">
              {formatBytes(current?.ram_used_bytes ?? 0)} / {formatBytes(current?.ram_total_bytes ?? 0)}
            </span>
          </div>
          <div className="text-[11px] font-mono text-[#64748B] mt-2 tabular-nums">
            Swap utilization: {(current?.swap_percent ?? 0).toFixed(1)}%
          </div>
        </div>

        <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-4">
          <div className="flex items-center justify-between text-xs font-mono text-[#94A3B8]">
            <span>Network I/O Rate</span>
            <Network className="w-4 h-4 text-[#F59E0B]" />
          </div>
          <div className="mt-2 flex items-baseline gap-3">
            <span className="text-xl font-semibold font-mono tabular-nums text-white">
              RX {formatRate(current?.net_rx_kbps ?? 0)}
            </span>
            <span className="text-xs font-mono text-[#F59E0B] tabular-nums">
              TX {formatRate(current?.net_tx_kbps ?? 0)}
            </span>
          </div>
          <div className="text-[11px] font-mono text-[#64748B] mt-2 tabular-nums">
            Total: {formatBytes(current?.net_total_rx_bytes ?? 0)} in ·{" "}
            {formatBytes(current?.net_total_tx_bytes ?? 0)} out
          </div>
        </div>

        <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-4">
          <div className="flex items-center justify-between text-xs font-mono text-[#94A3B8]">
            <span>Disk &amp; Uptime</span>
            <HardDrive className="w-4 h-4 text-[#CBD5E1]" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-white">
              {(current?.disk_percent ?? 0).toFixed(1)}%
            </span>
            <span className="text-xs font-mono text-[#64748B] tabular-nums">
              {formatBytes(current?.disk_used_bytes ?? 0)} / {formatBytes(current?.disk_total_bytes ?? 0)}
            </span>
          </div>
          <div className="text-[11px] font-mono text-[#64748B] mt-2 tabular-nums">
            Uptime {formatUptime(current?.uptime_seconds ?? 0)} · {current?.process_count ?? 0} procs
          </div>
        </div>
      </div>

      {/* Primary Historical CPU & RAM Chart */}
      <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-4">
          <div>
            <h3 className="text-sm font-semibold text-white">
              CPU &amp; Memory Historical Utilization (%)
            </h3>
            <p className="text-xs text-[#64748B] mt-0.5">
              Rolling {history.length}-sample time series across active OSINT engine execution
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs font-mono text-[#94A3B8]">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-[#00FF88]" />
              CPU %
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-[#22D3EE]" />
              Memory %
            </span>
          </div>
        </div>

        <div className="h-[280px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={history} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
              <defs>
                <linearGradient id="cpuAreaGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#00FF88" stopOpacity={0.28} />
                  <stop offset="95%" stopColor="#00FF88" stopOpacity={0.0} />
                </linearGradient>
                <linearGradient id="ramAreaGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#22D3EE" stopOpacity={0.22} />
                  <stop offset="95%" stopColor="#22D3EE" stopOpacity={0.0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="#1F2730" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="label"
                stroke="#64748B"
                tick={{ fill: "#64748B", fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
                tickLine={false}
                axisLine={{ stroke: "#1F2730" }}
                minTickGap={28}
              />
              <YAxis
                domain={[0, 100]}
                stroke="#64748B"
                tick={{ fill: "#64748B", fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
                tickLine={false}
                axisLine={false}
                tickFormatter={(v) => `${v}%`}
              />
              <Tooltip content={<TelemetryTooltip unit="%" />} />
              <Area
                type="monotone"
                dataKey="cpu_percent"
                name="CPU"
                stroke="#00FF88"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#cpuAreaGrad)"
                isAnimationActive={false}
              />
              <Area
                type="monotone"
                dataKey="ram_percent"
                name="Memory"
                stroke="#22D3EE"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#ramAreaGrad)"
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Network I/O & Per-Core CPU Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Network Throughput (KB/s)</h3>
              <p className="text-xs text-[#64748B] mt-0.5">
                Real-time inbound (RX) and outbound (TX) bandwidth
              </p>
            </div>
            <div className="flex items-center gap-3 text-xs font-mono text-[#94A3B8]">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-xs bg-[#22D3EE]" />
                RX
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-xs bg-[#F59E0B]" />
                TX
              </span>
            </div>
          </div>

          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={history} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid stroke="#1F2730" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="label"
                  stroke="#64748B"
                  tick={{ fill: "#64748B", fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
                  tickLine={false}
                  axisLine={{ stroke: "#1F2730" }}
                  minTickGap={32}
                />
                <YAxis
                  stroke="#64748B"
                  tick={{ fill: "#64748B", fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip content={<TelemetryTooltip unit=" KB/s" />} />
                <Line
                  type="monotone"
                  dataKey="net_rx_kbps"
                  name="Inbound RX"
                  stroke="#22D3EE"
                  strokeWidth={2}
                  dot={false}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="net_tx_kbps"
                  name="Outbound TX"
                  stroke="#F59E0B"
                  strokeWidth={2}
                  dot={false}
                  isAnimationActive={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Logical Core Distribution</h3>
              <p className="text-xs text-[#64748B] mt-0.5">
                Instantaneous utilization across {coreData.length} logical cores
              </p>
            </div>
            <Activity className="w-4 h-4 text-[#00FF88]" />
          </div>

          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={coreData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid stroke="#1F2730" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="core"
                  stroke="#64748B"
                  tick={{ fill: "#64748B", fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
                  tickLine={false}
                  axisLine={{ stroke: "#1F2730" }}
                />
                <YAxis
                  domain={[0, 100]}
                  stroke="#64748B"
                  tick={{ fill: "#64748B", fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
                  tickLine={false}
                  axisLine={false}
                  tickFormatter={(v) => `${v}%`}
                />
                <Tooltip content={<TelemetryTooltip unit="%" />} />
                <Bar
                  dataKey="usage"
                  name="Core Load"
                  fill="#00FF88"
                  radius={[3, 3, 0, 0]}
                  isAnimationActive={false}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Top Processes Table */}
      <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-white">Active Host Processes</h3>
          {current?.system && (
            <div className="text-xs font-mono text-[#64748B]">
              {current.system.platform} ({current.system.architecture}) · Python{" "}
              {current.system.python_version} · {current.system.hostname}
            </div>
          )}
        </div>

        <div className="overflow-x-auto border border-[#1F2730] rounded">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="bg-[#0B0E12] border-b border-[#1F2730] text-[#94A3B8] font-mono uppercase">
                <th className="py-2.5 px-3">PID</th>
                <th className="py-2.5 px-3">Process Name</th>
                <th className="py-2.5 px-3 text-right">CPU %</th>
                <th className="py-2.5 px-3 text-right">Memory %</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1F2730]">
              {(current?.top_processes || []).length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-5 px-3 text-center text-[#64748B]">
                    No process metrics available.
                  </td>
                </tr>
              ) : (
                current?.top_processes.map((proc) => (
                  <tr key={proc.pid} className="hover:bg-[#161B22]/60">
                    <td className="py-2 px-3 font-mono tabular-nums text-[#00FF88]">{proc.pid}</td>
                    <td className="py-2 px-3 font-mono text-white truncate max-w-[260px]">
                      {proc.name}
                    </td>
                    <td className="py-2 px-3 font-mono tabular-nums text-right text-[#CBD5E1]">
                      {proc.cpu_percent.toFixed(1)}%
                    </td>
                    <td className="py-2 px-3 font-mono tabular-nums text-right text-[#22D3EE]">
                      {proc.memory_percent.toFixed(2)}%
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
