export type PageId =
  | "overview"
  | "health"
  | "username"
  | "domain"
  | "email"
  | "website"
  | "image"
  | "ip"
  | "dns"
  | "link"
  | "history"
  | "engines"
  | "api"
  | "reports";

export interface AuthStatus {
  claimed: boolean;
  auth_required: boolean;
  app_name: string;
  version: string;
}

export interface EngineInfo {
  engine_id: string;
  name: string;
  category: string;
  status: "ready" | "missing_dependency" | "api_key_required" | "disabled" | "error";
  installed: boolean;
  version: string;
  requires_api_key: boolean;
  api_key_configured: boolean;
  license_name: string;
  official_repo: string;
  install_instructions: string;
  notes: string;
}

export interface InvestigationRecord {
  id: number;
  title: string;
  category: string;
  target: string;
  authorized_scope: string;
  selected_engines: string[];
  status: "pending" | "running" | "completed" | "failed" | "cancelled";
  progress_pct: number;
  summary: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  logs?: ExecutionLogRecord[];
  evidence?: EvidenceRecord[];
}

export interface NormalizedFinding {
  id?: number;
  investigation_id?: number;
  engine_name: string;
  finding_category: string;
  finding_title: string;
  public_source_url: string;
  retrieved_timestamp: string;
  verification_status: string;
  confidence_level: string;
  confidence_score: number;
  evidence_reference: string;
  error_or_limitation: string;
  summary: string;
  metadata: Record<string, unknown>;
  sources: string[];
}

export interface ExecutionLogRecord {
  id: number;
  engine_id: string;
  level: string;
  message: string;
  duration_ms: number;
  created_at: string;
}

export interface EvidenceRecord {
  id: number;
  investigation_id: number | null;
  evidence_ref: string;
  file_name: string;
  file_path: string;
  sha256: string;
  sha512: string;
  metadata: Record<string, unknown>;
  notes: string;
  created_at: string;
}

export interface ReportRecord {
  id: number;
  investigation_id: number;
  title: string;
  format: string;
  file_path: string;
  created_at: string;
}

export interface APISettingRecord {
  provider: string;
  env_var_name: string;
  enabled: boolean;
  rate_limit_rpm: number;
  timeout_seconds: number;
  configured: boolean;
  source: string;
  key_hint: string;
  signup_url?: string;
  tier_note?: string;
  updated_at: string;
}

export interface DashboardStatus {
  total_investigations: number;
  completed_investigations: number;
  failed_investigations: number;
  running_investigations: number;
  engines_total: number;
  installed_engines: number;
  missing_dependencies: number;
  api_key_required_engines: number;
  configured_apis: number;
  total_api_providers: number;
  available_reports: number;
  offline_mode: boolean;
  recent_investigations: InvestigationRecord[];
  recent_reports: ReportRecord[];
}

export interface LinkGraphNode {
  id: string;
  label: string;
  type: string;
  group: "root" | "engine" | "finding";
  confidence?: string;
  url?: string;
}

export interface LinkGraphEdge {
  source: string;
  target: string;
  relation: string;
}

export interface LinkGraphData {
  nodes: LinkGraphNode[];
  edges: LinkGraphEdge[];
  disclaimer: string;
}

export interface ProgressEvent {
  investigation_id: number;
  status: string;
  progress_pct: number;
  engine_id?: string;
  message: string;
  timestamp?: string;
}

export interface SystemHealthHistoryPoint {
  timestamp: string;
  epoch_ms: number;
  label: string;
  cpu_percent: number;
  ram_percent: number;
  disk_percent: number;
  net_rx_kbps: number;
  net_tx_kbps: number;
}

export interface SystemHealthProcess {
  pid: number;
  name: string;
  cpu_percent: number;
  memory_percent: number;
}

export interface SystemHealthSnapshot extends SystemHealthHistoryPoint {
  cpu_cores_count: number;
  cpu_per_core: number[];
  load_avg: [number, number, number];
  ram_used_bytes: number;
  ram_total_bytes: number;
  swap_percent: number;
  disk_used_bytes: number;
  disk_total_bytes: number;
  net_total_rx_bytes: number;
  net_total_tx_bytes: number;
  process_count: number;
  uptime_seconds: number;
  system: {
    platform: string;
    os_release: string;
    architecture: string;
    python_version: string;
    hostname: string;
  };
  top_processes: SystemHealthProcess[];
}

export interface SystemHealthResponse {
  current: SystemHealthSnapshot;
  history: SystemHealthHistoryPoint[];
  sample_interval_ms: number;
}
