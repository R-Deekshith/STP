import { getDb } from '../db/database.ts';
import { decryptSecret, generateId, redactSensitiveText } from '../security/crypto.ts';
import { logActivity } from '../services/activityService.ts';
import type { AuthContext } from '../services/authService.ts';
import {
  getWorkspaceProviderExecutionPhase,
  resolveConnectionStatusLabel,
} from '../services/providerLifecycleState.ts';
import type {
  IntegrationConfigDTO,
  IntegrationProvider,
  ProviderId,
  ScannerInfoDTO,
  ScannerStatus,
  TestingCategory,
} from '../../shared/types.ts';
import {
  aikidoAdapter,
  aquilaxAdapter,
  beaglesecurityAdapter,
  gitguardianAdapter,
  probelyAdapter,
} from './activeScanAdapters.ts';
import { epssAdapter, kevAdapter, osvAdapter } from './intelligenceAdapters.ts';
import {
  githubAdapter,
  semgrepAdapter,
  snykAdapter,
  sonarcloudAdapter,
  stackhawkAdapter,
} from './retrievalAdapters.ts';
import type { ProviderAdapter } from './types.ts';

export const ALL_PROVIDER_ADAPTERS: ProviderAdapter[] = [
  // Active API Scan Providers (5)
  aquilaxAdapter,
  gitguardianAdapter,
  aikidoAdapter,
  probelyAdapter,
  beaglesecurityAdapter,
  // Finding Retrieval Providers (5)
  snykAdapter,
  semgrepAdapter,
  sonarcloudAdapter,
  stackhawkAdapter,
  githubAdapter,
  // External Vulnerability Intelligence Feeds (3)
  osvAdapter,
  epssAdapter,
  kevAdapter,
];

export const AUTHENTICATED_INTEGRATION_IDS: IntegrationProvider[] = [
  'aquilax',
  'gitguardian',
  'aikido',
  'probely',
  'beaglesecurity',
  'snyk',
  'semgrep',
  'sonarcloud',
  'stackhawk',
  'github',
];

const ADAPTER_MAP = new Map<ProviderId, ProviderAdapter>(
  ALL_PROVIDER_ADAPTERS.map((a) => [a.id, a])
);

// These provider APIs are not available on their documented free tiers.
// In free-only deployments, block them server-side rather than relying on UI hints.
const FREE_TIER_RESTRICTED_PROVIDER_IDS = new Set<IntegrationProvider>([
  'aikido',
  'beaglesecurity',
  'semgrep',
  'stackhawk',
]);

export function isFreeOnlyMode(): boolean {
  return process.env.STP_FREE_ONLY_MODE === 'true';
}

export function isProviderRestrictedByFreeTier(providerId: string): boolean {
  return isFreeOnlyMode() && FREE_TIER_RESTRICTED_PROVIDER_IDS.has(providerId as IntegrationProvider);
}

export function getFreeTierRestrictionMessage(providerName: string): string {
  return `The ${providerName} integration is disabled by STP's free-only policy because its required API capability is not included in the free tier. No paid provider plan will be used.`;
}

export function getProviderAdapter(id: string): ProviderAdapter | undefined {
  return ADAPTER_MAP.get(id as ProviderId);
}

export async function syncProviderRegistryTable(): Promise<void> {
  const db = getDb();
  const now = new Date().toISOString();
  const sql = `
    INSERT INTO scanner_registry (
      id, name, category, secondary_categories_json, description, integration_method,
      capability_mode, auth_method, supported_inputs_json, pricing_quota_notes,
      binary_name, supported_project_types_json, supported_output_formats_json,
      documentation_url, install_hint, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      name = excluded.name,
      category = excluded.category,
      secondary_categories_json = excluded.secondary_categories_json,
      description = excluded.description,
      integration_method = excluded.integration_method,
      capability_mode = excluded.capability_mode,
      auth_method = excluded.auth_method,
      supported_inputs_json = excluded.supported_inputs_json,
      pricing_quota_notes = excluded.pricing_quota_notes,
      binary_name = NULL,
      supported_project_types_json = excluded.supported_project_types_json,
      supported_output_formats_json = excluded.supported_output_formats_json,
      documentation_url = excluded.documentation_url,
      install_hint = excluded.install_hint,
      updated_at = excluded.updated_at
  `;

  for (const adapter of ALL_PROVIDER_ADAPTERS) {
    await db.run(
      sql,
      adapter.id,
      adapter.name,
      adapter.category,
      JSON.stringify(adapter.secondaryCategories),
      adapter.description,
      adapter.integrationMethod,
      adapter.capabilityMode,
      adapter.authMethod,
      JSON.stringify(adapter.supportedInputs),
      adapter.pricingQuotaNotes,
      JSON.stringify(adapter.supportedProjectTypes),
      JSON.stringify(adapter.supportedOutputFormats),
      adapter.documentationUrl,
      adapter.setupHint,
      now,
      now
    );
  }
}

export async function refreshProviderStatus(workspaceId: string, providerId: string): Promise<ScannerInfoDTO> {
  const adapter = getProviderAdapter(providerId);
  if (!adapter) {
    throw new Error(`Unknown provider "${providerId}".`);
  }

  const db = getDb();
  const cfgRow = await db.get<{ config_json: string }>(
    'SELECT config_json FROM scanner_configurations WHERE workspace_id = ? AND scanner_id = ?',
    workspaceId,
    providerId
  );
  const scannerCfg = cfgRow ? (JSON.parse(cfgRow.config_json) as Record<string, unknown>) : {};

  let status: ScannerStatus = 'Not configured';
  let connected = false;
  let version: string | null = null;
  let errorDetails: string | null = null;
  const now = new Date().toISOString();

  if (isProviderRestrictedByFreeTier(providerId)) {
    status = 'Plan restricted';
    connected = false;
    errorDetails = getFreeTierRestrictionMessage(adapter.name);
  } else if (adapter.requiresToken) {
    const intRow = await db.get<{
      status: string;
      encrypted_token: string | null;
      config_json: string;
      error_message: string | null;
    }>(
      'SELECT status, encrypted_token, config_json, error_message FROM integrations WHERE workspace_id = ? AND provider = ?',
      workspaceId,
      providerId
    );

    if (!intRow || !intRow.encrypted_token) {
      status = 'Not configured';
      connected = false;
      errorDetails = `Configure API credentials for ${adapter.name} in Integrations.`;
    } else {
      const token = decryptSecret(intRow.encrypted_token);
      const intConfig = JSON.parse(intRow.config_json || '{}') as IntegrationConfigDTO;
      try {
        const res = await adapter.validateConnection(token, intConfig);
        status = res.status;
        connected = res.valid;
        version = res.version ?? null;
        errorDetails = res.valid ? null : redactSensitiveText(res.message);
        await db.run(
          'UPDATE integrations SET status = ?, last_validated_at = ?, error_message = ?, updated_at = ? WHERE workspace_id = ? AND provider = ?',
          res.status,
          now,
          errorDetails,
          now,
          workspaceId,
          providerId
        );
      } catch (err) {
        status = 'Unavailable';
        connected = false;
        errorDetails = redactSensitiveText(err instanceof Error ? err.message : 'Provider API unreachable.');
      }
    }
  } else {
    const res = await adapter.validateConnection('', {});
    status = res.status;
    connected = res.valid;
    version = res.version ?? null;
    errorDetails = res.valid ? null : redactSensitiveText(res.message);
  }

  await db.run(
    `INSERT INTO scanner_connections (
      id, workspace_id, scanner_id, status, installed, connected, version, last_checked_at, error_details
    ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
    ON CONFLICT(workspace_id, scanner_id) DO UPDATE SET
      status = excluded.status,
      installed = 1,
      connected = excluded.connected,
      version = excluded.version,
      last_checked_at = excluded.last_checked_at,
      error_details = excluded.error_details`,
    generateId('scn'),
    workspaceId,
    providerId,
    status,
    connected ? 1 : 0,
    version,
    now,
    errorDetails
  );

  const connRow = await db.get<{ last_success_at: string | null }>(
    'SELECT last_success_at FROM scanner_connections WHERE workspace_id = ? AND scanner_id = ?',
    workspaceId,
    providerId
  );

  return {
    id: adapter.id,
    name: adapter.name,
    category: adapter.category,
    secondaryCategories: adapter.secondaryCategories,
    description: adapter.description,
    integrationMethod: adapter.integrationMethod,
    capabilityMode: adapter.capabilityMode,
    authMethod: adapter.authMethod,
    supportedInputs: adapter.supportedInputs,
    pricingQuotaNotes: adapter.pricingQuotaNotes,
    status,
    statusLabel: resolveConnectionStatusLabel(
      status,
      getWorkspaceProviderExecutionPhase(workspaceId, adapter.id)
    ),
    installed: true,
    connected,
    version,
    lastCheckedAt: now,
    lastSuccessAt: connRow?.last_success_at ?? null,
    supportedProjectTypes: adapter.supportedProjectTypes,
    supportedOutputFormats: adapter.supportedOutputFormats,
    documentationUrl: adapter.documentationUrl,
    binaryName: null,
    installHint: adapter.setupHint,
    errorDetails,
    configuration: scannerCfg,
  };
}

export async function listWorkspaceProviders(workspaceId: string, forceRefresh = false): Promise<ScannerInfoDTO[]> {
  await syncProviderRegistryTable();
  const db = getDb();

  const existingRows = await db.all<{
    scanner_id: string;
    status: ScannerStatus;
    connected: number;
    version: string | null;
    last_checked_at: string | null;
    last_success_at: string | null;
    error_details: string | null;
  }>('SELECT * FROM scanner_connections WHERE workspace_id = ?', workspaceId);

  const existingMap = new Map(existingRows.map((r) => [r.scanner_id, r]));

  const configRows = await db.all<{ scanner_id: string; config_json: string }>(
    'SELECT scanner_id, config_json FROM scanner_configurations WHERE workspace_id = ?',
    workspaceId
  );
  const configMap = new Map(configRows.map((r) => [r.scanner_id, JSON.parse(r.config_json) as Record<string, unknown>]));

  const results: ScannerInfoDTO[] = [];
  for (const adapter of ALL_PROVIDER_ADAPTERS) {
    const existing = existingMap.get(adapter.id);
    if (isProviderRestrictedByFreeTier(adapter.id) || forceRefresh || !existing || !existing.last_checked_at) {
      results.push(await refreshProviderStatus(workspaceId, adapter.id));
    } else {
      results.push({
        id: adapter.id,
        name: adapter.name,
        category: adapter.category,
        secondaryCategories: adapter.secondaryCategories,
        description: adapter.description,
        integrationMethod: adapter.integrationMethod,
        capabilityMode: adapter.capabilityMode,
        authMethod: adapter.authMethod,
        supportedInputs: adapter.supportedInputs,
        pricingQuotaNotes: adapter.pricingQuotaNotes,
        status: existing.status,
        statusLabel: resolveConnectionStatusLabel(
          existing.status,
          getWorkspaceProviderExecutionPhase(workspaceId, adapter.id)
        ),
        installed: true,
        connected: existing.connected === 1,
        version: existing.version,
        lastCheckedAt: existing.last_checked_at,
        lastSuccessAt: existing.last_success_at,
        supportedProjectTypes: adapter.supportedProjectTypes,
        supportedOutputFormats: adapter.supportedOutputFormats,
        documentationUrl: adapter.documentationUrl,
        binaryName: null,
        installHint: adapter.setupHint,
        errorDetails: existing.error_details,
        configuration: configMap.get(adapter.id) ?? {},
      });
    }
  }

  return results;
}

export async function updateProviderConfig(
  auth: AuthContext,
  providerId: string,
  config: Record<string, unknown>
): Promise<void> {
  const adapter = getProviderAdapter(providerId);
  if (!adapter) {
    throw new Error(`Unknown provider "${providerId}".`);
  }
  if (isProviderRestrictedByFreeTier(providerId)) {
    throw new Error(getFreeTierRestrictionMessage(adapter.name));
  }

  const db = getDb();
  const now = new Date().toISOString();
  await db.run(
    `INSERT INTO scanner_configurations (id, workspace_id, scanner_id, config_json, updated_by, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(workspace_id, scanner_id) DO UPDATE SET
       config_json = excluded.config_json,
       updated_by = excluded.updated_by,
       updated_at = excluded.updated_at`,
    generateId('scfg'),
    auth.workspace.id,
    providerId,
    JSON.stringify(config),
    auth.user.id,
    now
  );

  await logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'provider.configure',
    resourceType: 'provider',
    resourceId: providerId,
    result: 'success',
  });
}

export async function markProviderLastSuccess(workspaceId: string, providerId: string): Promise<void> {
  const db = getDb();
  const now = new Date().toISOString();
  await db.run(
    `UPDATE scanner_connections
     SET last_success_at = ?, status = CASE WHEN status = 'Execution failed' THEN 'Connected' ELSE status END, error_details = NULL
     WHERE workspace_id = ? AND scanner_id = ?`,
    now,
    workspaceId,
    providerId
  );
}

export function getOperationalTestingCategories(scanners: ScannerInfoDTO[]): TestingCategory[] {
  const operational = new Set<TestingCategory>();
  for (const s of scanners) {
    if (s.status === 'Available' || s.status === 'Connected') {
      operational.add(s.category);
      for (const sec of s.secondaryCategories) operational.add(sec);
    }
  }
  return Array.from(operational);
}
