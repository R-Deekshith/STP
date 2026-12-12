import type {
  ActivityLogDTO,
  AssessmentDTO,
  FindingDTO,
  FindingEventDTO,
  FindingStatus,
  IntegrationDTO,
  IntegrationProvider,
  ProjectDTO,
  ProjectFileDTO,
  ProjectType,
  RemediationNoteDTO,
  ReportDTO,
  ReportFormat,
  ReportScopeType,
  RuntimeStatusDTO,
  ScannerInfoDTO,
  TestingCategory,
  UserDTO,
  WorkspaceDTO,
} from '../shared/types';

// Session token is held strictly in JS memory (never localStorage/sessionStorage)
let memoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  memoryToken = token;
}

export function getAuthToken(): string | null {
  return memoryToken;
}

export class ApiError extends Error {
  code: string;
  status: number;
  constructor(message: string, code = 'API_ERROR', status = 400) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body && !(init.body instanceof FormData)) {
    headers.set('Content-Type', 'application/json');
  }
  if (memoryToken) {
    headers.set('Authorization', `Bearer ${memoryToken}`);
  }

  const res = await fetch(`/api/v1${path}`, { ...init, headers });
  const text = await res.text();
  let data: unknown = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = {};
    }
  }

  if (!res.ok) {
    const errObj = (data as { error?: { code?: string; message?: string } })?.error;
    throw new ApiError(errObj?.message || `Request failed (${res.status})`, errObj?.code || 'HTTP_ERROR', res.status);
  }

  return data as T;
}

export interface OverviewResponse {
  runtimeStatus?: RuntimeStatusDTO;
  stats: {
    totalProjects: number;
    totalAssessments: number;
    totalFindings: number;
    criticalFindings: number;
    highFindings: number;
    mediumFindings: number;
    lowFindings: number;
    fixedFindings: number;
    availableScanners: number;
    totalScanners: number;
    connectedIntegrations: number;
  };
  severityBreakdown: { Critical: number; High: number; Medium: number; Low: number; Informational: number };
  operationalCategories: TestingCategory[];
  trendPoints: Array<{
    assessmentId: string;
    label: string;
    date: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  }>;
  recentAssessments: AssessmentDTO[];
  recentActivity: ActivityLogDTO[];
  projectsRequiringAttention: ProjectDTO[];
  recentCriticalFindings: FindingDTO[];
  scanners: Array<{
    id: string;
    name: string;
    category: TestingCategory;
    status: string;
    integrationMethod: string;
    capabilityMode?: string;
  }>;
}

async function uploadProjectZipViaApi(
  projectId: string,
  file: File,
  onProgress: (pct: number) => void
): Promise<{ file: ProjectFileDTO }> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `/api/v1/uploads/projects/${encodeURIComponent(projectId)}/zip`);
    if (memoryToken) xhr.setRequestHeader('Authorization', `Bearer ${memoryToken}`);
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable) onProgress(Math.round((ev.loaded / ev.total) * 100));
    };
    xhr.onload = () => {
      let parsed: { file?: ProjectFileDTO; error?: { message?: string } } = {};
      try {
        parsed = JSON.parse(xhr.responseText || '{}');
      } catch {
        // Ignore malformed error bodies and show the HTTP status.
      }
      if (xhr.status >= 200 && xhr.status < 300 && parsed.file) {
        resolve({ file: parsed.file });
      } else {
        reject(new Error(parsed.error?.message || `Upload failed with status ${xhr.status}`));
      }
    };
    xhr.onerror = () => reject(new Error('Network error during archive upload.'));
    const form = new FormData();
    form.append('archive', file);
    xhr.send(form);
  });
}

function encodeTusMetadata(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (let index = 0; index < bytes.length; index += 1) {
    binary += String.fromCharCode(bytes[index]);
  }
  return btoa(binary);
}

export async function uploadZipWithTus(
  upload: { endpoint: string; token: string; bucket: string; objectPath: string },
  file: File,
  onProgress: (pct: number) => void
): Promise<void> {
  const metadata = [
    ['bucketName', upload.bucket],
    ['objectName', upload.objectPath],
    ['contentType', 'application/zip'],
  ]
    .map(([key, value]) => `${key} ${encodeTusMetadata(value)}`)
    .join(',');

  const createResponse = await fetch(upload.endpoint, {
    method: 'POST',
    headers: {
      'Tus-Resumable': '1.0.0',
      'Upload-Length': String(file.size),
      'Upload-Metadata': metadata,
      'x-signature': upload.token,
    },
  });

  if (!createResponse.ok) {
    const details = (await createResponse.text()).slice(0, 500);
    throw new Error(`Storage could not start the resumable upload (HTTP ${createResponse.status}). ${details}`);
  }

  const location = createResponse.headers.get('Location');
  if (!location) {
    throw new Error('Storage did not expose the resumable upload URL. Check Supabase Storage CORS settings.');
  }

  const uploadUrl = new URL(location, upload.endpoint).toString();
  const chunkSize = 6 * 1024 * 1024;
  let offset = 0;

  while (offset < file.size) {
    const chunk = file.slice(offset, Math.min(offset + chunkSize, file.size));
    let attempts = 0;
    let completed = false;

    while (!completed) {
      try {
        const response = await fetch(uploadUrl, {
          method: 'PATCH',
          headers: {
            'Tus-Resumable': '1.0.0',
            'Upload-Offset': String(offset),
            'Content-Type': 'application/offset+octet-stream',
            'x-signature': upload.token,
          },
          body: chunk,
        });

        if (response.status === 409) {
          const head = await fetch(uploadUrl, {
            method: 'HEAD',
            headers: { 'Tus-Resumable': '1.0.0', 'x-signature': upload.token },
          });
          if (!head.ok) throw new Error(`Could not resume upload (HTTP ${head.status}).`);
          const serverOffset = Number(head.headers.get('Upload-Offset'));
          if (!Number.isFinite(serverOffset) || serverOffset < offset || serverOffset > file.size) {
            throw new Error('Storage returned an invalid upload offset.');
          }
          offset = serverOffset;
          completed = true;
          continue;
        }

        if (!response.ok) {
          const details = (await response.text()).slice(0, 500);
          throw new Error(`Upload chunk failed (HTTP ${response.status}). ${details}`);
        }

        const nextOffset = Number(response.headers.get('Upload-Offset'));
        if (!Number.isFinite(nextOffset) || nextOffset <= offset || nextOffset > file.size) {
          throw new Error('Storage returned an invalid upload offset.');
        }
        offset = nextOffset;
        completed = true;
      } catch (error) {
        attempts += 1;
        if (attempts >= 3) throw error;
        await new Promise((resolve) => window.setTimeout(resolve, attempts * 1000));
      }
    }

    onProgress(Math.min(99, Math.round((offset / file.size) * 100)));
  }
}

export const api = {
  health() {
    return request<{ status: string; service: string; timestamp: string; runtimeStatus: RuntimeStatusDTO }>('/health');
  },
  // Auth
  register(payload: { email: string; name: string; password: string; workspaceName?: string }) {
    return request<{ token: string; user: UserDTO; workspace: WorkspaceDTO }>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
  login(payload: { email: string; password: string }) {
    return request<{ token: string; user: UserDTO; workspace: WorkspaceDTO }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
  logout() {
    return request<{ success: boolean }>('/auth/logout', { method: 'POST' });
  },
  me() {
    return request<{ user: UserDTO; workspace: WorkspaceDTO }>('/auth/me');
  },

  // User & Workspace
  updateProfile(name: string) {
    return request<{ user: UserDTO }>('/users/profile', {
      method: 'PATCH',
      body: JSON.stringify({ name }),
    });
  },
  updateWorkspace(payload: { name?: string; retentionDays?: number }) {
    return request<{ workspace: WorkspaceDTO }>('/workspaces/current', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },
  // Overview
  getOverview() {
    return request<OverviewResponse>('/dashboard/overview');
  },

  // Projects
  listProjects() {
    return request<{ items: ProjectDTO[] }>('/projects');
  },
  getProject(id: string) {
    return request<{
      project: ProjectDTO;
      files: ProjectFileDTO[];
      assessments: AssessmentDTO[];
      findings: FindingDTO[];
    }>(`/projects/${encodeURIComponent(id)}`);
  },
  createProject(payload: {
    name: string;
    description?: string;
    projectType: ProjectType;
    repositoryUrl?: string | null;
    repositoryBranch?: string | null;
    targetUrl?: string | null;
    scopeNotes?: string;
    allowedTargets?: string[];
  }) {
    return request<{ project: ProjectDTO }>('/projects', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
  updateProject(
    id: string,
    payload: Partial<{
      name: string;
      description: string;
      projectType: ProjectType;
      repositoryUrl: string | null;
      repositoryBranch: string | null;
      targetUrl: string | null;
      scopeNotes: string;
      allowedTargets: string[];
      status: 'active' | 'archived';
    }>
  ) {
    return request<{ project: ProjectDTO }>(`/projects/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },
  deleteProject(id: string) {
    return request<{ success: boolean }>(`/projects/${encodeURIComponent(id)}`, { method: 'DELETE' });
  },

  async uploadProjectZip(
    projectId: string,
    file: File,
    onProgress: (pct: number) => void
  ): Promise<{ file: ProjectFileDTO }> {
    if (!file.name.toLowerCase().endsWith('.zip')) {
      throw new Error('Only .zip source archives are supported.');
    }
    if (file.size <= 0) {
      throw new Error('The selected ZIP archive is empty.');
    }

    const route = `/uploads/projects/${encodeURIComponent(projectId)}/zip`;
    const upload = await request<
      | { mode: 'server' }
      | { mode: 'supabase_tus'; fileId: string; endpoint: string; token: string; bucket: string; objectPath: string }
    >(`${route}/sign`, {
      method: 'POST',
      body: JSON.stringify({ originalFilename: file.name }),
    });

    if (upload.mode === 'server') {
      return uploadProjectZipViaApi(projectId, file, onProgress);
    }

    await uploadZipWithTus(upload, file, onProgress);
    const completed = await request<{ file: ProjectFileDTO }>(`${route}/complete`, {
      method: 'POST',
      body: JSON.stringify({ fileId: upload.fileId }),
    });
    onProgress(100);
    return completed;
  },

  // Scanners
  listScanners(refresh = false) {
    return request<{ items: ScannerInfoDTO[]; operationalCategories: TestingCategory[] }>(
      `/scanners${refresh ? '?refresh=true' : ''}`
    );
  },
  refreshScanner(id: string) {
    return request<{ scanner: ScannerInfoDTO }>(`/scanners/${encodeURIComponent(id)}/refresh`, { method: 'POST' });
  },
  saveScannerConfig(id: string, configuration: Record<string, unknown>) {
    return request<{ scanner: ScannerInfoDTO }>(`/scanners/${encodeURIComponent(id)}/config`, {
      method: 'PUT',
      body: JSON.stringify({ configuration }),
    });
  },

  // Assessments
  listAssessments(projectId?: string) {
    const qs = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
    return request<{ items: AssessmentDTO[] }>(`/assessments${qs}`);
  },
  getAssessment(id: string) {
    return request<{ assessment: AssessmentDTO }>(`/assessments/${encodeURIComponent(id)}`);
  },
  startAssessment(payload: {
    projectId: string;
    name: string;
    categories: TestingCategory[];
    scannerIds: string[];
    authorizationConfirmed: boolean;
    configuration?: Record<string, unknown>;
  }) {
    return request<{ assessment: AssessmentDTO }>('/assessments', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
  cancelAssessment(id: string) {
    return request<{ assessment: AssessmentDTO }>(`/assessments/${encodeURIComponent(id)}/cancel`, { method: 'POST' });
  },
  deleteAssessment(id: string) {
    return request<{ success: boolean; dataRetained: boolean }>(`/assessments/${encodeURIComponent(id)}`, { method: 'DELETE' });
  },
  clearAssessmentHistory() {
    return request<{ success: boolean; deletedCount: number; activeCount: number; dataRetained: boolean }>('/assessments', { method: 'DELETE' });
  },
  compareAssessments(baselineId: string, currentId: string) {
    return request<{
      comparison: {
        baseline: AssessmentDTO;
        current: AssessmentDTO;
        summary: { newCount: number; fixedCount: number; persistentCount: number; changedCount: number };
        newFindings: FindingDTO[];
        fixedFindings: FindingDTO[];
        persistentFindings: FindingDTO[];
        changedFindings: Array<{ finding: FindingDTO; previousSeverity: string; currentSeverity: string }>;
        caveats: string[];
      };
    }>(`/assessments/compare?baselineId=${encodeURIComponent(baselineId)}&currentId=${encodeURIComponent(currentId)}`);
  },

  // Findings
  listFindings(params: Record<string, string | number | undefined>) {
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== '') sp.set(k, String(v));
    }
    return request<{ items: FindingDTO[]; total: number }>(`/findings?${sp.toString()}`);
  },
  getFinding(id: string) {
    return request<{ finding: FindingDTO; events: FindingEventDTO[]; notes: RemediationNoteDTO[] }>(
      `/findings/${encodeURIComponent(id)}`
    );
  },
  updateFindingsStatus(findingIds: string[], status: FindingStatus) {
    return request<{ updatedCount: number }>('/findings/status', {
      method: 'PATCH',
      body: JSON.stringify({ findingIds, status }),
    });
  },
  addFindingNote(id: string, content: string) {
    return request<{ note: RemediationNoteDTO }>(`/findings/${encodeURIComponent(id)}/notes`, {
      method: 'POST',
      body: JSON.stringify({ content }),
    });
  },

  // Integrations
  listIntegrations() {
    return request<{ items: IntegrationDTO[] }>('/integrations');
  },
  connectIntegration(
    provider: IntegrationProvider,
    payload: { token?: string; config: IntegrationDTO['config'] }
  ) {
    return request<{ integration: IntegrationDTO }>(`/integrations/${provider}/connect`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
  syncIntegration(provider: IntegrationProvider, projectId: string) {
    return request<{ importedCount: number; assessmentId: string }>(`/integrations/${provider}/sync`, {
      method: 'POST',
      body: JSON.stringify({ projectId }),
    });
  },
  disconnectIntegration(provider: IntegrationProvider) {
    return request<{ success: boolean }>(`/integrations/${provider}`, { method: 'DELETE' });
  },

  // Reports
  listReports() {
    return request<{ items: ReportDTO[] }>('/reports');
  },
  createReport(payload: {
    title: string;
    scopeType: ReportScopeType;
    projectId?: string | null;
    assessmentIds?: string[];
    findingIds?: string[];
  }) {
    return request<{ report: ReportDTO }>('/reports', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
  previewReport(id: string) {
    return request<{
      payload: {
        title: string;
        generatedAt: string;
        generatedBy: string;
        workspaceName: string;
        scopeType: string;
        scannersUsed: string[];
        executiveSummary: string;
        summary: {
          totalFindings: number;
          critical: number;
          high: number;
          medium: number;
          low: number;
          informational: number;
        };
        findings: Array<{
          id: string;
          title: string;
          severity: string;
          status: string;
          category: string;
          scannerName: string;
          affectedComponent: string;
          lineNumber: number | null;
          cveReference: string | null;
          cweReference: string | null;
          description: string;
          technicalEvidence: string;
          remediationGuidance: string;
        }>;
        limitations: string[];
        conclusion: string;
        isDemo: boolean;
      };
    }>(`/reports/${encodeURIComponent(id)}/preview`);
  },
  async downloadReport(id: string, format: ReportFormat, filenameHint: string): Promise<void> {
    const headers = new Headers();
    if (memoryToken) headers.set('Authorization', `Bearer ${memoryToken}`);
    const res = await fetch(`/api/v1/reports/${encodeURIComponent(id)}/export?format=${format}`, { headers });
    if (!res.ok) {
      throw new Error(`Failed to export ${format.toUpperCase()} report.`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const ext = format === 'markdown' ? 'md' : format;
    const clean = filenameHint.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 48) || 'stp-report';
    a.download = `${clean}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  // Activity
  listActivity(params: Record<string, string | number | undefined>) {
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== '') sp.set(k, String(v));
    }
    return request<{ items: ActivityLogDTO[]; total: number }>(`/activity?${sp.toString()}`);
  },
};
