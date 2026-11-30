import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Cpu,
  Database,
  Download,
  FileText,
  Globe,
  HardDrive,
  History,
  Image as ImageIcon,
  KeyRound,
  LayoutDashboard,
  Lock,
  Mail,
  Menu,
  Network,
  RefreshCw,
  Search,
  Server,
  Shield,
  UserSearch,
  X,
} from "lucide-react";
import { OSINTClient } from "./api/osintClient";
import { AuthGate } from "./components/AuthGate";
import { CategoryInvestigationView } from "./components/CategoryInvestigationView";
import { ApiSettingsView, EngineManagerView } from "./components/EnginesAndApiView";
import {
  InvestigationHistoryView,
  ReportsCenterView,
} from "./components/HistoryAndReportsView";
import { ImageForensicsView } from "./components/ImageForensicsView";
import { LinkGraphCanvas } from "./components/LinkGraphCanvas";
import { SystemHealthView } from "./components/SystemHealthView";
import { Area, AreaChart, ResponsiveContainer, Tooltip, YAxis } from "recharts";
import type {
  APISettingRecord,
  AuthStatus,
  DashboardStatus,
  EngineInfo,
  InvestigationRecord,
  LinkGraphData,
  PageId,
  ReportRecord,
  SystemHealthResponse,
} from "./types/osint";

interface NavItem {
  id: PageId;
  label: string;
  section: "Overview" | "Intelligence" | "Operations";
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "OSINT Overview", section: "Overview", icon: LayoutDashboard },
  { id: "health", label: "System Health", section: "Overview", icon: Activity },
  { id: "username", label: "Username Intelligence", section: "Intelligence", icon: UserSearch },
  { id: "domain", label: "Domain Intelligence", section: "Intelligence", icon: Globe },
  { id: "email", label: "Email Security", section: "Intelligence", icon: Mail },
  { id: "website", label: "Website Intelligence", section: "Intelligence", icon: Search },
  { id: "image", label: "Image Intelligence", section: "Intelligence", icon: ImageIcon },
  { id: "ip", label: "IP Intelligence", section: "Intelligence", icon: Server },
  { id: "dns", label: "DNS Intelligence", section: "Intelligence", icon: Database },
  { id: "link", label: "Link Analysis", section: "Intelligence", icon: Network },
  { id: "history", label: "Investigation History", section: "Operations", icon: History },
  { id: "engines", label: "Engine Manager", section: "Operations", icon: Cpu },
  { id: "api", label: "API Configuration", section: "Operations", icon: KeyRound },
  { id: "reports", label: "Reports Center", section: "Operations", icon: FileText },
];

export default function App() {
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [unlocked, setUnlocked] = useState(false);
  const [activePage, setActivePage] = useState<PageId>("overview");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [dashboard, setDashboard] = useState<DashboardStatus | null>(null);
  const [engines, setEngines] = useState<EngineInfo[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationRecord[]>([]);
  const [apiSettings, setApiSettings] = useState<APISettingRecord[]>([]);
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [overviewHealth, setOverviewHealth] = useState<SystemHealthResponse | null>(null);

  const [linkInvId, setLinkInvId] = useState<number>(0);
  const [linkGraph, setLinkGraph] = useState<LinkGraphData | null>(null);
  const [linkNotice, setLinkNotice] = useState("");
  const [loading, setLoading] = useState(false);
  const [syncError, setSyncError] = useState("");
  const [authError, setAuthError] = useState("");

  const client = useMemo(
    () =>
      new OSINTClient(() => {
        setUnlocked(false);
      }),
    [],
  );

  const loadAuthStatus = useCallback(async () => {
    try {
      const st = await client.authStatus();
      setAuthStatus(st);
      setAuthError("");
    } catch (err) {
      setAuthError(
        err instanceof Error ? err.message : "Connecting to TRAX GHOST OSINT backend...",
      );
    }
  }, [client]);

  useEffect(() => {
    void loadAuthStatus();
  }, [loadAuthStatus]);

  useEffect(() => {
    if (authStatus) return;
    const timer = window.setInterval(() => {
      void loadAuthStatus();
    }, 2000);
    return () => window.clearInterval(timer);
  }, [authStatus, loadAuthStatus]);

  const refreshAll = useCallback(async () => {
    if (!client.hasToken()) return;
    setLoading(true);
    setSyncError("");
    try {
      const [st, engs, invs, apis, reps, health] = await Promise.all([
        client.getDashboardStatus(),
        client.listEngines(),
        client.listInvestigations(undefined, 100),
        client.listApiSettings(),
        client.listReports(),
        client.getSystemHealth(40),
      ]);
      setDashboard(st);
      setEngines(engs);
      setInvestigations(invs);
      setApiSettings(apis);
      setReports(reps);
      setOverviewHealth(health);
      if (invs.length > 0 && linkInvId === 0) {
        setLinkInvId(invs[0].id);
      }
    } catch (err) {
      setSyncError(err instanceof Error ? err.message : "Failed to synchronize OSINT workspace.");
    } finally {
      setLoading(false);
    }
  }, [client, linkInvId]);

  useEffect(() => {
    if (unlocked) {
      void refreshAll();
    }
  }, [unlocked, refreshAll]);

  useEffect(() => {
    if (!unlocked || activePage !== "overview") return;
    const timer = window.setInterval(() => {
      void client
        .getSystemHealth(40)
        .then(setOverviewHealth)
        .catch(() => {});
    }, 2500);
    return () => window.clearInterval(timer);
  }, [unlocked, activePage, client]);

  useEffect(() => {
    if (unlocked && activePage === "link" && linkInvId > 0) {
      void (async () => {
        try {
          const g = await client.getLinkGraph(linkInvId);
          setLinkGraph(g);
        } catch {
          setLinkGraph(null);
        }
      })();
    }
  }, [unlocked, activePage, linkInvId, client]);

  const handleAuthenticate = async (passcode: string) => {
    await client.createSession(passcode);
    await loadAuthStatus();
    setUnlocked(true);
  };

  const handleExportLinkFormat = async (engineId: "gephi" | "maltego") => {
    if (!linkInvId) return;
    setLinkNotice(`Generating ${engineId.toUpperCase()} graph export...`);
    try {
      const inv = await client.createInvestigation({
        category: "link",
        target: String(linkInvId),
        engines: [engineId],
        title: `${engineId.toUpperCase()} Graph Export for Investigation #${linkInvId}`,
        auto_run: false,
      });
      await client.runInvestigation(inv.id, false);
      const res = await client.getInvestigationResults(inv.id);
      const refPath = res.findings[0]?.evidence_reference || "Saved to reports directory";
      setLinkNotice(`Export completed: ${refPath}`);
      void refreshAll();
    } catch (err) {
      setLinkNotice(err instanceof Error ? err.message : "Export failed.");
    }
  };

  if (!authStatus) {
    return (
      <div className="min-h-screen bg-[#07090B] flex flex-col items-center justify-center p-6 text-center gap-4">
        <div className="font-mono text-xs text-[#00FF88]">
          {authError ? "Initializing TRAX GHOST OSINT Engine..." : "Connecting to TRAX GHOST OSINT Engine..."}
        </div>
        {authError && (
          <div className="max-w-md bg-[#11151A] border border-[#1F2730] rounded-md px-4 py-3 text-xs font-mono text-[#94A3B8] space-y-3">
            <div>{authError}</div>
            <button
              type="button"
              onClick={() => void loadAuthStatus()}
              className="inline-flex items-center gap-1.5 bg-[#0B0E12] border border-[#24303D] hover:border-[#00FF88] px-3 py-1.5 rounded text-xs font-mono text-[#00FF88] cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Retry Connection</span>
            </button>
          </div>
        )}
      </div>
    );
  }

  if (!unlocked) {
    return <AuthGate status={authStatus} onAuthenticate={handleAuthenticate} />;
  }

  const activeNav = NAV_ITEMS.find((n) => n.id === activePage) || NAV_ITEMS[0];

  const renderPage = () => {
    switch (activePage) {
      case "overview":
        return (
          <div className="space-y-6">
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-[#1F2730] pb-4">
              <div>
                <h2 className="text-xl font-semibold text-white tracking-tight">
                  OSINT Intelligence Overview
                </h2>
                <p className="text-sm text-[#94A3B8] mt-1">
                  Unified command view across 35 real third-party OSINT adapters, encrypted API vault,
                  and forensic evidence reports.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void refreshAll()}
                className="inline-flex items-center gap-1.5 bg-[#11151A] border border-[#24303D] hover:border-[#00FF88] px-3 py-1.5 rounded text-xs font-mono text-[#CBD5E1] cursor-pointer self-start"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
                <span>Sync Status</span>
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
              <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-4">
                <div className="text-xs font-mono uppercase text-[#94A3B8]">Ready Engines</div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-2xl font-semibold font-mono tabular-nums text-[#00FF88]">
                    {dashboard?.installed_engines ?? 0}
                  </span>
                  <span className="text-xs font-mono text-[#64748B] tabular-nums">
                    / {dashboard?.engines_total ?? engines.length} total
                  </span>
                </div>
                <div className="text-[11px] font-mono text-[#64748B] mt-2">
                  {dashboard?.missing_dependencies ?? 0} missing CLI ·{" "}
                  {dashboard?.api_key_required_engines ?? 0} API key needed
                </div>
              </div>

              <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-4">
                <div className="text-xs font-mono uppercase text-[#94A3B8]">Investigations</div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-2xl font-semibold font-mono tabular-nums text-white">
                    {dashboard?.total_investigations ?? 0}
                  </span>
                  <span className="text-xs font-mono text-[#22D3EE] tabular-nums">
                    {dashboard?.completed_investigations ?? 0} completed
                  </span>
                </div>
                <div className="text-[11px] font-mono text-[#64748B] mt-2">
                  {dashboard?.running_investigations ?? 0} running ·{" "}
                  {dashboard?.failed_investigations ?? 0} stopped
                </div>
              </div>

              <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-4">
                <div className="text-xs font-mono uppercase text-[#94A3B8]">API Providers</div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-2xl font-semibold font-mono tabular-nums text-[#22D3EE]">
                    {dashboard?.configured_apis ?? 0}
                  </span>
                  <span className="text-xs font-mono text-[#64748B] tabular-nums">
                    / {dashboard?.total_api_providers ?? 13} configured
                  </span>
                </div>
                <div className="text-[11px] font-mono text-[#64748B] mt-2">
                  Fernet encrypted SQLite vault
                </div>
              </div>

              <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-4">
                <div className="text-xs font-mono uppercase text-[#94A3B8]">Reports Ready</div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-2xl font-semibold font-mono tabular-nums text-white">
                    {dashboard?.available_reports ?? 0}
                  </span>
                  <span className="text-xs font-mono text-[#00FF88]">HTML / JSON / CSV / TXT</span>
                </div>
                <div className="text-[11px] font-mono text-[#64748B] mt-2">
                  With source & evidence hashes
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
              <div className="lg:col-span-2 bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-white">Recent Investigations</h3>
                  <button
                    type="button"
                    onClick={() => setActivePage("history")}
                    className="text-xs font-mono text-[#00FF88] hover:underline cursor-pointer"
                  >
                    View All
                  </button>
                </div>
                <div className="overflow-x-auto border border-[#1F2730] rounded">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr className="bg-[#0B0E12] border-b border-[#1F2730] text-[#94A3B8] font-mono uppercase">
                        <th className="py-2 px-3">ID</th>
                        <th className="py-2 px-3">Category</th>
                        <th className="py-2 px-3">Target</th>
                        <th className="py-2 px-3">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1F2730]">
                      {(dashboard?.recent_investigations || []).length === 0 ? (
                        <tr>
                          <td colSpan={4} className="py-5 px-3 text-center text-[#64748B]">
                            No investigations yet. Launch a check from any intelligence module.
                          </td>
                        </tr>
                      ) : (
                        dashboard?.recent_investigations.map((inv) => (
                          <tr key={inv.id} className="hover:bg-[#161B22]/60">
                            <td className="py-2 px-3 font-mono text-[#00FF88]">#{inv.id}</td>
                            <td className="py-2 px-3 font-mono uppercase text-[#22D3EE]">
                              {inv.category}
                            </td>
                            <td className="py-2 px-3 font-mono text-white truncate max-w-[200px]">
                              {inv.target}
                            </td>
                            <td className="py-2 px-3 font-mono uppercase text-[#CBD5E1]">
                              {inv.status}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">Quick Module Launch</h3>
                <div className="grid grid-cols-1 gap-2">
                  {(
                    [
                      ["health", "System Health Telemetry (Live)"],
                      ["username", "Username Intelligence (5 engines)"],
                      ["domain", "Domain Intelligence (7 engines)"],
                      ["email", "Email Security (4 engines)"],
                      ["website", "Website & URL Intel (6 engines)"],
                      ["image", "Image & Evidence Forensics"],
                      ["ip", "IP & Network Intel (6 engines)"],
                      ["engines", "Inspect Third-Party Engines"],
                    ] as Array<[PageId, string]>
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setActivePage(id)}
                      className="text-left px-3 py-2 rounded bg-[#0B0E12] border border-[#1F2730] hover:border-[#00FF88] text-xs font-mono text-[#CBD5E1] cursor-pointer transition-colors"
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Live System Health Summary Section */}
            <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-5 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-semibold text-white">System Health</h3>
                  <p className="text-xs text-[#64748B] mt-0.5">
                    Real-time CPU, RAM, and network utilization across active operations
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setActivePage("health")}
                  className="inline-flex items-center gap-1.5 bg-[#0B0E12] border border-[#24303D] hover:border-[#00FF88] px-3 py-1.5 rounded text-xs font-mono text-[#00FF88] cursor-pointer self-start whitespace-nowrap shrink-0"
                >
                  <Activity className="w-3.5 h-3.5" />
                  <span>Open Full Telemetry</span>
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-4 gap-4 items-center">
                <div className="space-y-3 font-mono text-xs">
                  <div className="flex items-center justify-between border-b border-[#1F2730] pb-2">
                    <span className="text-[#94A3B8]">CPU Load</span>
                    <span className="text-[#00FF88] tabular-nums font-semibold">
                      {(overviewHealth?.current.cpu_percent ?? 0).toFixed(1)}%
                    </span>
                  </div>
                  <div className="flex items-center justify-between border-b border-[#1F2730] pb-2">
                    <span className="text-[#94A3B8]">Memory</span>
                    <span className="text-[#22D3EE] tabular-nums font-semibold">
                      {(overviewHealth?.current.ram_percent ?? 0).toFixed(1)}%
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-[#94A3B8]">Net RX / TX</span>
                    <span className="text-[#F59E0B] tabular-nums font-semibold">
                      {(overviewHealth?.current.net_rx_kbps ?? 0).toFixed(1)} /{" "}
                      {(overviewHealth?.current.net_tx_kbps ?? 0).toFixed(1)} KB/s
                    </span>
                  </div>
                </div>

                <div className="md:col-span-3 h-[120px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart
                      data={overviewHealth?.history || []}
                      margin={{ top: 4, right: 6, left: -24, bottom: 0 }}
                    >
                      <defs>
                        <linearGradient id="overviewCpuGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#00FF88" stopOpacity={0.28} />
                          <stop offset="95%" stopColor="#00FF88" stopOpacity={0.0} />
                        </linearGradient>
                        <linearGradient id="overviewRamGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#22D3EE" stopOpacity={0.2} />
                          <stop offset="95%" stopColor="#22D3EE" stopOpacity={0.0} />
                        </linearGradient>
                      </defs>
                      <YAxis
                        domain={[0, 100]}
                        tick={{ fill: "#64748B", fontSize: 10, fontFamily: "JetBrains Mono" }}
                        tickLine={false}
                        axisLine={false}
                      />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0B0E12",
                          borderColor: "#24303D",
                          fontSize: "11px",
                          fontFamily: "JetBrains Mono",
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="cpu_percent"
                        name="CPU %"
                        stroke="#00FF88"
                        strokeWidth={1.75}
                        fill="url(#overviewCpuGrad)"
                        isAnimationActive={false}
                      />
                      <Area
                        type="monotone"
                        dataKey="ram_percent"
                        name="RAM %"
                        stroke="#22D3EE"
                        strokeWidth={1.75}
                        fill="url(#overviewRamGrad)"
                        isAnimationActive={false}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          </div>
        );

      case "health":
        return <SystemHealthView client={client} />;

      case "username":
        return (
          <CategoryInvestigationView
            client={client}
            category="username"
            title="Username Intelligence"
            description="Multi-engine public handle lookup across Sherlock, Maigret, WhatsMyName, Blackbird, and Social Analyzer with deduplication and false-positive filtering."
            targetLabel="Authorized Target Username"
            targetPlaceholder="e.g. octocat"
            policyNotice="Limit investigations to your own usernames or explicitly authorized audits."
            engines={engines}
            onCompleted={() => void refreshAll()}
          />
        );

      case "domain":
        return (
          <CategoryInvestigationView
            client={client}
            category="domain"
            title="Domain Intelligence"
            description="Passive subdomain discovery, Certificate Transparency (crt.sh), ICANN RDAP, WHOIS, DNSx, OWASP Amass, Subfinder, and theHarvester."
            targetLabel="Authorized Domain"
            targetPlaceholder="e.g. example.org"
            policyNotice="Use passive sources or investigate owned/explicitly authorized domains only."
            engines={engines}
            onCompleted={() => void refreshAll()}
          />
        );

      case "email":
        return (
          <CategoryInvestigationView
            client={client}
            category="email"
            title="Email Security Intelligence"
            description="Authorized exposure and domain posture checks via Have I Been Pwned, Holehe, Epieos, GHunt, plus SPF/DMARC verification."
            targetLabel="Authorized Email Address"
            targetPlaceholder="e.g. security@example.org"
            policyNotice="Authorized audits only. Never collect credentials or attempt account access."
            engines={engines}
            onCompleted={() => void refreshAll()}
          />
        );

      case "website":
        return (
          <CategoryInvestigationView
            client={client}
            category="website"
            title="Website & URL Intelligence"
            description="URL and domain threat reputation, archive snapshots, and passive DNS via VirusTotal, urlscan.io, Wayback Machine, DNSDumpster, SecurityTrails, and URLhaus."
            targetLabel="Target URL or Hostname"
            targetPlaceholder="e.g. https://example.org"
            policyNotice="Respect official API rate limits and terms of service."
            engines={engines}
            onCompleted={() => void refreshAll()}
          />
        );

      case "image":
        return (
          <ImageForensicsView
            client={client}
            engines={engines}
            onRefreshDashboard={() => void refreshAll()}
          />
        );

      case "ip":
        return (
          <CategoryInvestigationView
            client={client}
            category="ip"
            title="IP & Network Intelligence"
            description="Public IP reputation, ASN/BGP ownership, ISP context, and DNS posture via Shodan, Censys, GreyNoise, RIPEstat, IPinfo, and DNSViz."
            targetLabel="Target IPv4 / IPv6 Address"
            targetPlaceholder="e.g. 93.184.216.34"
            policyNotice="Restrict infrastructure analysis to owned or authorized assets."
            engines={engines}
            onCompleted={() => void refreshAll()}
          />
        );

      case "dns":
        return (
          <CategoryInvestigationView
            client={client}
            category="dns"
            title="DNS Intelligence"
            description="DNS resolution verification, DNSSEC diagnostics, and Certificate Transparency validation via DNSx, DNSViz, and crt.sh."
            targetLabel="Authorized Domain"
            targetPlaceholder="e.g. example.org"
            policyNotice="DNS queries follow authorized passive/diagnostic standards."
            engines={engines}
            onCompleted={() => void refreshAll()}
          />
        );

      case "link":
        return (
          <div className="space-y-6">
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-[#1F2730] pb-4">
              <div>
                <h2 className="text-xl font-semibold text-white tracking-tight">
                  Link Analysis & Visualization
                </h2>
                <p className="text-sm text-[#94A3B8] mt-1">
                  Interactive entity-relationship graph with Gephi (.gexf) and Maltego (.csv) export.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={linkInvId || ""}
                  onChange={(e) => setLinkInvId(Number(e.target.value))}
                  className="bg-[#11151A] border border-[#24303D] rounded px-3 py-1.5 text-xs font-mono text-white"
                >
                  {investigations.length === 0 ? (
                    <option value="">No investigations</option>
                  ) : (
                    investigations.map((inv) => (
                      <option key={inv.id} value={inv.id}>
                        #{inv.id} [{inv.category.toUpperCase()}] {inv.target}
                      </option>
                    ))
                  )}
                </select>
                <button
                  type="button"
                  disabled={!linkInvId}
                  onClick={() => void handleExportLinkFormat("gephi")}
                  className="inline-flex items-center gap-1.5 bg-[#11151A] border border-[#24303D] hover:border-[#00FF88] disabled:opacity-40 rounded px-3 py-1.5 text-xs font-mono text-[#00FF88] cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export Gephi GEXF</span>
                </button>
                <button
                  type="button"
                  disabled={!linkInvId}
                  onClick={() => void handleExportLinkFormat("maltego")}
                  className="inline-flex items-center gap-1.5 bg-[#11151A] border border-[#24303D] hover:border-[#22D3EE] disabled:opacity-40 rounded px-3 py-1.5 text-xs font-mono text-[#22D3EE] cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export Maltego CSV</span>
                </button>
              </div>
            </div>

            {linkNotice && <div className="text-xs font-mono text-[#00FF88]">{linkNotice}</div>}

            {linkGraph ? (
              <LinkGraphCanvas graph={linkGraph} />
            ) : (
              <div className="bg-[#11151A] border border-[#1F2730] rounded-lg p-8 text-center text-sm text-[#64748B]">
                Run or select an investigation to render its entity-relationship graph.
              </div>
            )}
          </div>
        );

      case "history":
        return (
          <InvestigationHistoryView
            client={client}
            investigations={investigations}
            onRefresh={() => void refreshAll()}
            onOpenLinkGraph={(id) => {
              setLinkInvId(id);
              setActivePage("link");
            }}
          />
        );

      case "engines":
        return (
          <EngineManagerView
            client={client}
            engines={engines}
            onRefresh={() => void refreshAll()}
          />
        );

      case "api":
        return (
          <ApiSettingsView
            client={client}
            settings={apiSettings}
            onRefresh={() => void refreshAll()}
          />
        );

      case "reports":
        return (
          <ReportsCenterView
            client={client}
            investigations={investigations}
            reports={reports}
            onRefresh={() => void refreshAll()}
          />
        );
    }
  };

  return (
    <div className="min-h-screen bg-[#07090B] text-[#E6EDF3] flex">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-[#0B0E12] border-r border-[#1F2730] flex flex-col transition-transform lg:static lg:translate-x-0 ${
          mobileNavOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="h-14 px-5 border-b border-[#1F2730] flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-[#00FF88]" />
            <div>
              <div className="text-sm font-bold tracking-wider text-white font-mono">
                TRAX GHOST
              </div>
              <div className="text-[10px] font-mono text-[#64748B]">OSINT ENGINE v1.0</div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="lg:hidden text-[#94A3B8] hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {(["Overview", "Intelligence", "Operations"] as const).map((section) => (
            <div key={section}>
              <div className="px-2.5 mb-1.5 text-[10px] font-mono uppercase tracking-widest text-[#64748B]">
                {section}
              </div>
              <div className="space-y-0.5">
                {NAV_ITEMS.filter((n) => n.section === section).map((item) => {
                  const Icon = item.icon;
                  const active = activePage === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setActivePage(item.id);
                        setMobileNavOpen(false);
                      }}
                      className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                        active
                          ? "bg-[#00FF88]/10 text-[#00FF88] border border-[#00FF88]/30"
                          : "text-[#94A3B8] hover:text-white hover:bg-[#11151A] border border-transparent"
                      }`}
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-4 border-t border-[#1F2730] text-[11px] font-mono text-[#64748B] flex items-center justify-between">
          <span>TRAX TECHNOLOGIES</span>
          <HardDrive className="w-3.5 h-3.5 text-[#00FF88]" />
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-[#1F2730] bg-[#0B0E12] px-4 lg:px-6 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden text-[#94A3B8] hover:text-white"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-xs font-mono text-[#64748B] whitespace-nowrap shrink-0">
              OSINT / <span className="text-white">{activeNav.label.toUpperCase()}</span>
            </div>
          </div>

          <div className="hidden md:flex items-center gap-5 text-xs font-mono text-[#94A3B8] whitespace-nowrap shrink-0">
            <span className="flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-[#00FF88]" />
              <span className="tabular-nums">
                {dashboard?.installed_engines ?? 0}/{dashboard?.engines_total ?? 35} ENGINES READY
              </span>
            </span>
            <span className="text-[#24303D]">|</span>
            <span className="tabular-nums">{dashboard?.total_investigations ?? 0} CASES</span>
          </div>

          <div className="flex items-center gap-3 whitespace-nowrap shrink-0">
            <span
              className={`text-xs font-mono ${
                dashboard?.offline_mode ? "text-[#F59E0B]" : "text-[#00FF88]"
              }`}
            >
              {dashboard?.offline_mode ? "OFFLINE MODE" : "ONLINE"}
            </span>
            <button
              type="button"
              onClick={() => {
                client.setToken(null);
                setUnlocked(false);
              }}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#11151A] border border-[#24303D] hover:border-[#EF4444]/60 text-xs font-mono text-[#CBD5E1] cursor-pointer"
            >
              <Lock className="w-3 h-3" />
              <span>Lock</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-5 lg:p-7 max-w-[1440px] w-full mx-auto">
          {syncError && (
            <div className="mb-4 flex items-center justify-between gap-3 bg-[#EF4444]/10 border border-[#EF4444]/30 rounded px-3.5 py-2 text-xs text-[#FCA5A5]">
              <span>{syncError}</span>
              <button
                type="button"
                onClick={() => setSyncError("")}
                className="text-[#FCA5A5] hover:text-white cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
          {renderPage()}
        </main>
      </div>
    </div>
  );
}
