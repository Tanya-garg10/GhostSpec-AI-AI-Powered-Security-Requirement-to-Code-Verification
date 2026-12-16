import type {
  AuthUser,
  DashboardData,
  DriftDashboardResponse,
  ProjectDetailResponse,
  ProjectSummary,
} from '../types';

export class ApiClient {
  private token: string | null = null;

  setToken(token: string | null) {
    this.token = token;
  }

  getToken(): string | null {
    return this.token;
  }

  private async request<T>(url: string, options: RequestInit = {}): Promise<T> {
    const headers = new Headers(options.headers || {});
    if (this.token) {
      headers.set('Authorization', `Bearer ${this.token}`);
    }
    if (!(options.body instanceof FormData) && !headers.has('Content-Type') && options.body) {
      headers.set('Content-Type', 'application/json');
    }

    const res = await fetch(url, { ...options, headers });
    const text = await res.text();
    let json: unknown = {};
    try {
      json = text ? JSON.parse(text) : {};
    } catch {
      throw new Error(res.ok ? 'Invalid server response format.' : `Request failed (${res.status}).`);
    }

    if (!res.ok) {
      const errObj = json as { error?: string };
      throw new Error(errObj.error || `Request failed with status ${res.status}`);
    }

    return json as T;
  }

  async register(email: string, name: string, password: string): Promise<{ token: string; user: AuthUser }> {
    return this.request('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, name, password }),
    });
  }

  async login(email: string, password: string): Promise<{ token: string; user: AuthUser }> {
    return this.request('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
  }

  async getDashboard(): Promise<DashboardData> {
    return this.request('/api/dashboard');
  }

  async getProjects(): Promise<{ projects: ProjectSummary[] }> {
    return this.request('/api/projects');
  }

  async createProject(payload: {
    name: string;
    description: string;
    languages: string[];
  }): Promise<{ project: ProjectSummary }> {
    return this.request('/api/projects', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async getProjectDetail(projectId: string): Promise<ProjectDetailResponse> {
    return this.request(`/api/projects/${encodeURIComponent(projectId)}`);
  }

  async analyzeProject(
    projectId: string,
    formData: FormData
  ): Promise<{
    result: {
      runId: string;
      durationMs: number;
      filesAnalyzed: number;
      totalRequirements: number;
      coverageScore: number;
    };
  }> {
    return this.request(`/api/projects/${encodeURIComponent(projectId)}/analyze`, {
      method: 'POST',
      body: formData,
    });
  }

  async askAssistant(
    projectId: string,
    question: string,
    requirementCode?: string
  ): Promise<{
    answer: string;
    provider: 'gemini' | 'deterministic';
    grounded_references: Array<{ type: 'requirement' | 'file' | 'finding'; label: string }>;
  }> {
    return this.request(`/api/projects/${encodeURIComponent(projectId)}/assistant`, {
      method: 'POST',
      body: JSON.stringify({ question, requirementCode }),
    });
  }

  async downloadReport(projectId: string, format: 'pdf' | 'json'): Promise<{ blob: Blob; filename: string }> {
    const headers = new Headers();
    if (this.token) {
      headers.set('Authorization', `Bearer ${this.token}`);
    }
    const res = await fetch(`/api/projects/${encodeURIComponent(projectId)}/report?format=${format}`, {
      headers,
    });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(text || `Report download failed (${res.status})`);
    }
    const disposition = res.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="([^"]+)"/);
    const filename = match ? match[1] : `ghostspec_report.${format}`;
    const blob = await res.blob();
    return { blob, filename };
  }

  async getProjectDrift(projectId: string, driftId?: string): Promise<DriftDashboardResponse> {
    const query = driftId ? `?driftId=${encodeURIComponent(driftId)}` : '';
    return this.request(`/api/projects/${encodeURIComponent(projectId)}/drift${query}`);
  }

  async revalidateDrift(
    projectId: string,
    driftReportId: string,
    requirementId?: string
  ): Promise<{
    updated: Array<{
      req_code: string;
      new_status: string;
      revalidation_state: string;
      summary: string;
    }>;
  }> {
    return this.request(`/api/projects/${encodeURIComponent(projectId)}/drift/revalidate`, {
      method: 'POST',
      body: JSON.stringify({ driftReportId, requirementId }),
    });
  }
}

export const apiClient = new ApiClient();
