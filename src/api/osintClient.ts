import type {
  APISettingRecord,
  AuthStatus,
  DashboardStatus,
  EngineInfo,
  EvidenceRecord,
  ExecutionLogRecord,
  InvestigationRecord,
  LinkGraphData,
  NormalizedFinding,
  ProgressEvent,
  ReportRecord,
  SystemHealthResponse,
} from "../types/osint";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export class OSINTClient {
  private token: string | null = null;
  private onUnauthorized?: () => void;

  constructor(onUnauthorized?: () => void) {
    this.onUnauthorized = onUnauthorized;
  }

  setToken(token: string | null): void {
    this.token = token;
  }

  hasToken(): boolean {
    return Boolean(this.token);
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers || {});
    if (this.token) {
      headers.set("Authorization", `Bearer ${this.token}`);
    }
    if (!(init.body instanceof FormData) && init.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const res = await fetch(path, { ...init, headers });
    if (res.status === 401 && path !== "/api/osint/auth/session") {
      this.token = null;
      this.onUnauthorized?.();
      throw new ApiError(401, "Operator session expired or unauthorized.");
    }
    const rawText = await res.text();
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      if (rawText) {
        try {
          const body = JSON.parse(rawText);
          if (typeof body?.detail === "string") {
            msg = body.detail;
          } else {
            msg = rawText;
          }
        } catch {
          msg = rawText.trimStart().startsWith("<")
            ? `HTTP ${res.status}: OSINT API proxy unavailable.`
            : rawText;
        }
      }
      throw new ApiError(res.status, msg);
    }
    try {
      return JSON.parse(rawText) as T;
    } catch {
      if (rawText.trimStart().startsWith("<")) {
        throw new ApiError(
          502,
          "OSINT API returned HTML instead of JSON. Ensure the TRAX GHOST backend server is running.",
        );
      }
      throw new ApiError(502, "OSINT API returned an invalid JSON response.");
    }
  }

  authStatus(): Promise<AuthStatus> {
    return this.request<AuthStatus>("/api/osint/auth/status");
  }

  async createSession(passcode: string): Promise<string> {
    const data = await this.request<{ access_token: string }>("/api/osint/auth/session", {
      method: "POST",
      body: JSON.stringify({ passcode }),
    });
    this.token = data.access_token;
    return data.access_token;
  }

  getDashboardStatus(): Promise<DashboardStatus> {
    return this.request<DashboardStatus>("/api/osint/status");
  }

  getSystemHealth(limit = 120): Promise<SystemHealthResponse> {
    return this.request<SystemHealthResponse>(`/api/osint/system-health?limit=${limit}`);
  }

  async listEngines(): Promise<EngineInfo[]> {
    const data = await this.request<{ engines: EngineInfo[] }>("/api/osint/engines");
    return data.engines;
  }

  testEngine(engineId: string): Promise<{
    engine_id: string;
    name: string;
    available: boolean;
    status: string;
    version: string;
    details: string;
  }> {
    return this.request(`/api/osint/engines/${encodeURIComponent(engineId)}/test`, {
      method: "POST",
    });
  }

  createInvestigation(payload: {
    category: string;
    target: string;
    engines: string[];
    title?: string;
    authorized_scope?: string;
    auto_run?: boolean;
  }): Promise<InvestigationRecord> {
    return this.request<InvestigationRecord>("/api/osint/investigations", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async listInvestigations(category?: string, limit = 50): Promise<InvestigationRecord[]> {
    const params = new URLSearchParams();
    if (category) params.set("category", category);
    params.set("limit", String(limit));
    const data = await this.request<{ investigations: InvestigationRecord[] }>(
      `/api/osint/investigations?${params.toString()}`,
    );
    return data.investigations;
  }

  getInvestigation(id: number): Promise<InvestigationRecord> {
    return this.request<InvestigationRecord>(`/api/osint/investigations/${id}`);
  }

  runInvestigation(id: number, background = true): Promise<Record<string, unknown>> {
    return this.request(`/api/osint/investigations/${id}/run?background=${background}`, {
      method: "POST",
    });
  }

  cancelInvestigation(id: number): Promise<{ investigation_id: number; cancelled: boolean }> {
    return this.request(`/api/osint/investigations/${id}/cancel`, {
      method: "POST",
    });
  }

  getInvestigationResults(id: number): Promise<{
    investigation: InvestigationRecord;
    findings: NormalizedFinding[];
    logs: ExecutionLogRecord[];
    evidence: EvidenceRecord[];
  }> {
    return this.request(`/api/osint/investigations/${id}/results`);
  }

  getLinkGraph(id: number): Promise<LinkGraphData> {
    return this.request<LinkGraphData>(`/api/osint/link-graph/${id}`);
  }

  async listReports(): Promise<ReportRecord[]> {
    const data = await this.request<{ reports: ReportRecord[] }>("/api/osint/reports");
    return data.reports;
  }

  exportReport(investigationId: number, format: "html" | "json" | "csv" | "txt"): Promise<ReportRecord> {
    return this.request<ReportRecord>("/api/osint/reports/export", {
      method: "POST",
      body: JSON.stringify({ investigation_id: investigationId, format }),
    });
  }

  async downloadReport(report: ReportRecord): Promise<void> {
    const headers = new Headers();
    if (this.token) {
      headers.set("Authorization", `Bearer ${this.token}`);
    }
    const res = await fetch(`/api/osint/reports/${report.id}/download`, { headers });
    if (!res.ok) {
      throw new ApiError(res.status, `Download failed (HTTP ${res.status})`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    const ext = report.format.toLowerCase();
    a.download = `trax_ghost_osint_${report.investigation_id}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async listApiSettings(): Promise<APISettingRecord[]> {
    const data = await this.request<{ providers: APISettingRecord[] }>("/api/osint/api-settings");
    return data.providers;
  }

  updateApiSetting(
    provider: string,
    payload: {
      api_key?: string;
      enabled?: boolean;
      rate_limit_rpm?: number;
      timeout_seconds?: number;
    },
  ): Promise<APISettingRecord> {
    return this.request<APISettingRecord>(`/api/osint/api-settings/${encodeURIComponent(provider)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  }

  uploadEvidence(
    file: File,
    notes: string,
  ): Promise<{
    investigation: InvestigationRecord;
    findings: NormalizedFinding[];
    evidence: EvidenceRecord[];
  }> {
    const form = new FormData();
    form.append("file", file);
    form.append("notes", notes);
    return this.request("/api/osint/evidence/upload", {
      method: "POST",
      body: form,
    });
  }

  async listEvidence(): Promise<EvidenceRecord[]> {
    const data = await this.request<{ evidence: EvidenceRecord[] }>("/api/osint/evidence");
    return data.evidence;
  }

  subscribeProgress(
    investigationId: number,
    onEvent: (event: ProgressEvent) => void,
    onClose?: () => void,
  ): () => void {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/osint/investigations/${investigationId}`);
    ws.onmessage = (ev) => {
      try {
        const parsed = JSON.parse(ev.data) as ProgressEvent;
        onEvent(parsed);
      } catch {
        // ignore malformed frame
      }
    };
    ws.onclose = () => {
      onClose?.();
    };
    return () => {
      try {
        ws.close();
      } catch {
        // ignore close error
      }
    };
  }
}
