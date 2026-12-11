import type {
  CapabilityMode,
  IntegrationConfigDTO,
  IntegrationMethod,
  ProjectType,
  ProviderId,
  ScannerStatus,
  SeverityLevel,
  TestingCategory,
} from '../../shared/types.ts';

export interface RawProviderFinding {
  ruleId: string;
  title: string;
  severity: SeverityLevel;
  confidence: 'High' | 'Medium' | 'Low';
  category: string;
  affectedComponent: string;
  lineNumber: number | null;
  description: string;
  technicalEvidence: string;
  remediationGuidance: string;
  cveReference?: string | null;
  cweReference?: string | null;
  epssScore?: number | null;
  epssPercentile?: number | null;
  isKev?: boolean;
  kevDueDate?: string | null;
  kevRansomwareUse?: string | null;
}

export interface ProviderValidationResult {
  valid: boolean;
  status: ScannerStatus;
  message: string;
  discoveredOrg?: string;
  discoveredTargetId?: string;
  version?: string | null;
}

export interface ProviderExecutionContext {
  workspaceId: string;
  projectId: string;
  projectName: string;
  projectType: ProjectType;
  repositoryUrl: string | null;
  repositoryBranch?: string | null;
  targetUrl: string | null;
  allowedTargets: string[];
  extractDir: string | null;
  zipFilePath: string | null;
  token?: string;
  providerConfig: IntegrationConfigDTO;
  assessmentConfig: Record<string, unknown>;
  signal?: AbortSignal;
  onProgress?: (info: { remoteScanId?: string; phase?: 'submitted' | 'running'; note?: string }) => void;
}

export interface ProviderExecutionResult {
  findings: RawProviderFinding[];
  totalFetched: number;
  remoteScanId?: string;
  deferredRemotePoll?: boolean;
  warnings: string[];
  skippedReason?: string;
}

export interface ProviderAdapter {
  id: ProviderId;
  name: string;
  category: TestingCategory;
  secondaryCategories: TestingCategory[];
  description: string;
  integrationMethod: IntegrationMethod;
  capabilityMode: CapabilityMode;
  authMethod: string;
  requiresToken: boolean;
  supportedInputs: string[];
  pricingQuotaNotes: string;
  supportedProjectTypes: ProjectType[];
  supportedOutputFormats: string[];
  documentationUrl: string;
  setupHint: string;
  validateConnection: (token: string, config: IntegrationConfigDTO) => Promise<ProviderValidationResult>;
  execute: (ctx: ProviderExecutionContext) => Promise<ProviderExecutionResult>;
}
