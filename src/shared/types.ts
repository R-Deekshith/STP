export type ProjectType =
  | 'Source Code'
  | 'Web Application'
  | 'API'
  | 'Infrastructure'
  | 'Container'
  | 'TLS/SSL Target';

export type TestingCategory =
  | 'SAST'
  | 'SCA'
  | 'Secret Detection'
  | 'DAST'
  | 'API Security'
  | 'IaC Security'
  | 'Container Security'
  | 'Vulnerability Intelligence'
  | 'Dependency Vulnerability Analysis';

export type CapabilityMode = 'active_scan' | 'finding_retrieval' | 'vuln_intelligence';

export type ScannerStatus =
  | 'Available'
  | 'Connected'
  | 'Not configured'
  | 'Authentication failed'
  | 'Insufficient permissions'
  | 'Rate limited'
  | 'Plan restricted'
  | 'Unavailable'
  | 'Execution failed';

export type ProviderLifecycleStatus =
  | 'Not Connected'
  | 'Plan restricted'
  | 'Connected'
  | 'Scan Submitted'
  | 'Running'
  | 'Completed'
  | 'Completed with Errors'
  | 'Failed'
  | 'Skipped';

export type IntegrationMethod = 'Cloud Scan API' | 'Findings Sync API' | 'Public Intelligence API';

export type AssessmentStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'partially_completed'
  | 'failed'
  | 'cancelled';

export type SeverityLevel =
  | 'Critical'
  | 'High'
  | 'Medium'
  | 'Low'
  | 'Informational';

export type FindingStatus =
  | 'Open'
  | 'In Review'
  | 'Confirmed'
  | 'False Positive'
  | 'Accepted Risk'
  | 'Resolved';

export type IntegrationProvider =
  | 'aquilax'
  | 'gitguardian'
  | 'aikido'
  | 'probely'
  | 'beaglesecurity'
  | 'snyk'
  | 'semgrep'
  | 'sonarcloud'
  | 'stackhawk'
  | 'github';

export type ProviderId = IntegrationProvider | 'osv' | 'epss' | 'kev';

export type ReportFormat = 'pdf' | 'json' | 'markdown' | 'csv';

export type ReportScopeType =
  | 'assessment'
  | 'project'
  | 'multi_assessment'
  | 'selected_findings'
  | 'workspace_posture';

export interface UserDTO {
  id: string;
  email: string;
  name: string;
  isGuest: boolean;
  createdAt: string;
}

export interface WorkspaceDTO {
  id: string;
  name: string;
  slug: string;
  isGuest: boolean;
  retentionDays: number;
  role: 'owner' | 'admin' | 'analyst' | 'viewer';
  createdAt: string;
}

export interface ProjectDTO {
  id: string;
  workspaceId: string;
  name: string;
  description: string;
  projectType: ProjectType;
  repositoryUrl: string | null;
  repositoryBranch: string | null;
  targetUrl: string | null;
  scopeNotes: string;
  allowedTargets: string[];
  status: 'active' | 'archived';
  isDemo: boolean;
  ownerId: string;
  ownerName: string;
  lastAssessmentAt: string | null;
  createdAt: string;
  updatedAt: string;
  scanCount?: number;
  openFindingCount?: number;
  criticalCount?: number;
  highCount?: number;
}

export interface ProjectFileDTO {
  id: string;
  projectId: string;
  originalFilename: string;
  archiveSizeBytes: number;
  extractedFilesCount: number;
  extractedSizeBytes: number;
  sha256: string;
  storageBackend?: 'supabase' | 'local_temp';
  storageObjectPath?: string | null;
  status: 'active' | 'superseded' | 'rejected';
  uploadedBy: string;
  createdAt: string;
}

export interface ScannerInfoDTO {
  id: string;
  name: string;
  category: TestingCategory;
  secondaryCategories: TestingCategory[];
  description: string;
  integrationMethod: IntegrationMethod;
  capabilityMode: CapabilityMode;
  authMethod: string;
  supportedInputs: string[];
  pricingQuotaNotes: string;
  status: ScannerStatus;
  statusLabel?: ProviderLifecycleStatus;
  installed: boolean;
  connected: boolean;
  version: string | null;
  lastCheckedAt: string | null;
  lastSuccessAt: string | null;
  supportedProjectTypes: ProjectType[];
  supportedOutputFormats: string[];
  documentationUrl: string;
  binaryName: string | null;
  installHint: string;
  errorDetails: string | null;
  configuration: Record<string, unknown>;
}

export interface AssessmentScannerProgressDTO {
  scannerId: string;
  scannerName: string;
  status: AssessmentStatus;
  statusLabel?: ProviderLifecycleStatus;
  remoteScanId?: string | null;
  startedAt: string | null;
  completedAt: string | null;
  findingsCount: number;
  errorMessage: string | null;
}

export interface AssessmentDTO {
  id: string;
  workspaceId: string;
  projectId: string;
  projectName?: string;
  name: string;
  assessmentType: string;
  executionMode: CapabilityMode | 'demo';
  categories: TestingCategory[];
  targetSummary: string;
  authorizationConfirmed: boolean;
  authorizedBy: string;
  status: AssessmentStatus;
  progressPercent: number;
  isDemo: boolean;
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
  summary: {
    totalFindings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    informational: number;
  };
  scanners: AssessmentScannerProgressDTO[];
  errorMessage: string | null;
}

export interface FindingDTO {
  id: string;
  fingerprint: string;
  workspaceId: string;
  projectId: string;
  projectName?: string;
  assessmentId: string;
  assessmentName?: string;
  scannerId: string;
  scannerName: string;
  sourceOrigin: 'api_scan' | 'finding_retrieval' | 'vuln_intelligence' | 'demo';
  title: string;
  severity: SeverityLevel;
  confidence: 'High' | 'Medium' | 'Low';
  category: string;
  affectedComponent: string;
  lineNumber: number | null;
  description: string;
  technicalEvidence: string;
  remediationGuidance: string;
  cveReference: string | null;
  cweReference: string | null;
  epssScore?: number | null;
  epssPercentile?: number | null;
  isKev?: boolean;
  kevDueDate?: string | null;
  kevRansomwareUse?: string | null;
  status: FindingStatus;
  assignedTo: string | null;
  assignedToName?: string | null;
  isDemo: boolean;
  firstDetectedAt: string;
  lastDetectedAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface FindingEventDTO {
  id: string;
  findingId: string;
  actorName: string;
  eventType: string;
  oldValue: string | null;
  newValue: string | null;
  createdAt: string;
}

export interface RemediationNoteDTO {
  id: string;
  findingId: string;
  authorId: string;
  authorName: string;
  content: string;
  createdAt: string;
}

export interface IntegrationConfigDTO {
  organization?: string;
  groupId?: string;
  projectKey?: string;
  repoOwner?: string;
  repoName?: string;
  targetId?: string;
  applicationToken?: string;
  deploymentSlug?: string;
  domainId?: string;
  containerRepoId?: string;
  baseUrl?: string;
}

export interface IntegrationDTO {
  id: string;
  workspaceId: string;
  provider: IntegrationProvider;
  displayName: string;
  capabilityMode: 'active_scan' | 'finding_retrieval';
  authMethod: string;
  supportedInputs: string[];
  pricingQuotaNotes: string;
  documentationUrl: string;
  status:
    | 'Not configured'
    | 'Connected'
    | 'Authentication failed'
    | 'Insufficient permissions'
    | 'Rate limited'
    | 'Plan restricted'
    | 'Disconnected';
  statusLabel?: ProviderLifecycleStatus;
  config: IntegrationConfigDTO;
  hasCredentials: boolean;
  lastValidatedAt: string | null;
  lastSyncAt: string | null;
  lastImportedCount: number;
  errorMessage: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ReportDTO {
  id: string;
  workspaceId: string;
  projectId: string | null;
  projectName?: string | null;
  title: string;
  scopeType: ReportScopeType;
  assessmentIds: string[];
  findingIds: string[];
  summary: {
    totalFindings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    informational: number;
  };
  isDemo: boolean;
  createdByName: string;
  createdAt: string;
}

export interface ActivityLogDTO {
  id: string;
  workspaceId: string;
  userId: string | null;
  userName: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  result: 'success' | 'failure' | 'denied';
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface RuntimeStatusDTO {
  architecture: 'api_only';
  databaseMode: 'supabase_postgres' | 'local_sqlite_unconfigured';
  storageMode: 'supabase_storage' | 'local_temp_unconfigured';
  supabaseDbConfigured: boolean;
  supabaseStorageConfigured: boolean;
  productionPersistenceEnforced: boolean;
  storageBucket: string | null;
}
