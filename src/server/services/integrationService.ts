import { getDb, withTransaction } from '../db/database.ts';
import {
  AUTHENTICATED_INTEGRATION_IDS,
  getFreeTierRestrictionMessage,
  getProviderAdapter,
  isProviderRestrictedByFreeTier,
  syncProviderRegistryTable,
} from '../providers/registry.ts';
import { decryptSecret, encryptSecret, generateId, redactSensitiveText } from '../security/crypto.ts';
import { logActivity } from './activityService.ts';
import type { AuthContext } from './authService.ts';
import { upsertNormalizedFindings } from './findingService.ts';
import {
  getWorkspaceProviderExecutionPhase,
  resolveConnectionStatusLabel,
} from './providerLifecycleState.ts';
import type { IntegrationConfigDTO, IntegrationDTO, IntegrationProvider } from '../../shared/types.ts';

function toIntegrationStatus(status: string): IntegrationDTO['status'] {
  if (
    status === 'Connected' ||
    status === 'Authentication failed' ||
    status === 'Insufficient permissions' ||
    status === 'Rate limited' ||
    status === 'Plan restricted' ||
    status === 'Disconnected'
  ) {
    return status;
  }
  return 'Not configured';
}

export async function listIntegrations(workspaceId: string): Promise<IntegrationDTO[]> {
  const db = getDb();
  const rows = await db.all<{
    id: string;
    workspace_id: string;
    provider: IntegrationProvider;
    display_name: string;
    status: IntegrationDTO['status'];
    encrypted_token: string | null;
    config_json: string;
    last_validated_at: string | null;
    last_sync_at: string | null;
    last_imported_count: number;
    error_message: string | null;
    created_at: string;
    updated_at: string;
  }>('SELECT * FROM integrations WHERE workspace_id = ?', workspaceId);

  const byProvider = new Map(rows.map((r) => [r.provider, r]));
  const now = new Date().toISOString();

  return AUTHENTICATED_INTEGRATION_IDS.map((providerId) => {
    const adapter = getProviderAdapter(providerId)!;
    const capabilityMode = adapter.capabilityMode === 'active_scan' ? 'active_scan' : 'finding_retrieval';
    const row = byProvider.get(providerId);
    const freeTierRestricted = isProviderRestrictedByFreeTier(providerId);
    const restrictionMessage = freeTierRestricted ? getFreeTierRestrictionMessage(adapter.name) : null;

    if (!row) {
      return {
        id: `${providerId}_unconfigured`,
        workspaceId,
        provider: providerId,
        displayName: adapter.name,
        capabilityMode,
        authMethod: adapter.authMethod,
        supportedInputs: adapter.supportedInputs,
        pricingQuotaNotes: adapter.pricingQuotaNotes,
        documentationUrl: adapter.documentationUrl,
        status: freeTierRestricted ? 'Plan restricted' : 'Not configured',
        statusLabel: freeTierRestricted ? 'Plan restricted' : 'Not Connected',
        config: {},
        hasCredentials: false,
        lastValidatedAt: null,
        lastSyncAt: null,
        lastImportedCount: 0,
        errorMessage: restrictionMessage,
        createdAt: now,
        updatedAt: now,
      };
    }

    const mappedStatus = toIntegrationStatus(row.status);
    return {
      id: row.id,
      workspaceId: row.workspace_id,
      provider: row.provider,
      displayName: adapter.name,
      capabilityMode,
      authMethod: adapter.authMethod,
      supportedInputs: adapter.supportedInputs,
      pricingQuotaNotes: adapter.pricingQuotaNotes,
      documentationUrl: adapter.documentationUrl,
      status: freeTierRestricted ? 'Plan restricted' : mappedStatus,
      statusLabel: freeTierRestricted ? 'Plan restricted' : resolveConnectionStatusLabel(
        mappedStatus,
        getWorkspaceProviderExecutionPhase(workspaceId, row.provider)
      ),
      config: JSON.parse(row.config_json || '{}'),
      hasCredentials: Boolean(row.encrypted_token),
      lastValidatedAt: row.last_validated_at,
      lastSyncAt: row.last_sync_at,
      lastImportedCount: Number(row.last_imported_count ?? 0),
      errorMessage: restrictionMessage || row.error_message,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  });
}

export async function configureAndValidateIntegration(
  auth: AuthContext,
  provider: IntegrationProvider,
  params: { token?: string; config: IntegrationConfigDTO }
): Promise<IntegrationDTO> {
  if (!AUTHENTICATED_INTEGRATION_IDS.includes(provider)) {
    throw new Error(`Unsupported integration provider "${provider}".`);
  }
  const adapter = getProviderAdapter(provider);
  if (!adapter) throw new Error(`Unsupported provider "${provider}".`);
  if (isProviderRestrictedByFreeTier(provider)) throw new Error(getFreeTierRestrictionMessage(adapter.name));

  await syncProviderRegistryTable();
  const db = getDb();
  const existing = await db.get<{ id: string; encrypted_token: string | null }>(
    'SELECT id, encrypted_token FROM integrations WHERE workspace_id = ? AND provider = ?',
    auth.workspace.id,
    provider
  );

  let rawToken = params.token?.trim() || '';
  if (!rawToken && existing?.encrypted_token) {
    rawToken = decryptSecret(existing.encrypted_token);
  }
  if (!rawToken) {
    throw new Error('API token or credentials are required to configure this integration.');
  }

  let validation: Awaited<ReturnType<typeof adapter.validateConnection>>;
  try {
    validation = await adapter.validateConnection(rawToken, params.config);
  } catch (err) {
    validation = {
      valid: false,
      status: 'Authentication failed',
      message: err instanceof Error ? err.message : 'Network error reaching provider API.',
    };
  }

  const sanitizedMessage = redactSensitiveText(validation.message);

  const finalConfig: IntegrationConfigDTO = {
    ...params.config,
    ...(validation.discoveredOrg && !params.config.organization ? { organization: validation.discoveredOrg } : {}),
    ...(validation.discoveredTargetId && !params.config.targetId ? { targetId: validation.discoveredTargetId } : {}),
  };

  const encrypted = validation.status === 'Authentication failed' ? null : encryptSecret(rawToken);
  const now = new Date().toISOString();
  const id = existing?.id ?? generateId('int');
  const persistedStatus = toIntegrationStatus(validation.status);

  await db.run(
    `INSERT INTO integrations (
      id, workspace_id, provider, display_name, status, encrypted_token, config_json,
      last_validated_at, error_message, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(workspace_id, provider) DO UPDATE SET
      display_name = excluded.display_name,
      status = excluded.status,
      encrypted_token = excluded.encrypted_token,
      config_json = excluded.config_json,
      last_validated_at = excluded.last_validated_at,
      error_message = excluded.error_message,
      updated_at = excluded.updated_at`,
    id,
    auth.workspace.id,
    provider,
    adapter.name,
    persistedStatus,
    encrypted,
    JSON.stringify(finalConfig),
    now,
    validation.valid ? null : sanitizedMessage,
    auth.user.id,
    now,
    now
  );

  // Sync verified status to scanner_connections so Scanner Center & Assessment launcher reflect it immediately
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
    auth.workspace.id,
    provider,
    validation.status,
    validation.valid ? 1 : 0,
    validation.version ?? null,
    now,
    validation.valid ? null : sanitizedMessage
  );

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'integration.connect',
    resourceType: 'integration',
    resourceId: provider,
    result: validation.valid ? 'success' : 'failure',
    metadata: { status: validation.status, message: sanitizedMessage },
  });

  const list = await listIntegrations(auth.workspace.id);
  const item = list.find((i) => i.provider === provider);
  if (!item) throw new Error('Failed to load integration record.');
  return item;
}

export async function syncIntegrationFindings(
  auth: AuthContext,
  provider: IntegrationProvider,
  projectId: string
): Promise<{ importedCount: number; assessmentId: string; warnings: string[] }> {
  if (!AUTHENTICATED_INTEGRATION_IDS.includes(provider)) {
    throw new Error(`Unsupported integration provider "${provider}".`);
  }
  const adapter = getProviderAdapter(provider);
  if (!adapter) throw new Error(`Unsupported provider "${provider}".`);
  if (isProviderRestrictedByFreeTier(provider)) throw new Error(getFreeTierRestrictionMessage(adapter.name));

  await syncProviderRegistryTable();
  const db = getDb();
  const project = await db.get<{
    id: string;
    name: string;
    project_type: string;
    repository_url: string | null;
    repository_branch: string | null;
    target_url: string | null;
    allowed_targets_json: string;
  }>(
    'SELECT id, name, project_type, repository_url, repository_branch, target_url, allowed_targets_json FROM projects WHERE id = ? AND workspace_id = ?',
    projectId,
    auth.workspace.id
  );
  if (!project) throw new Error('Target project not found in workspace.');

  const row = await db.get<{
    id: string;
    status: string;
    encrypted_token: string | null;
    config_json: string;
  }>(
    'SELECT id, status, encrypted_token, config_json FROM integrations WHERE workspace_id = ? AND provider = ?',
    auth.workspace.id,
    provider
  );

  if (!row || !row.encrypted_token || row.status !== 'Connected') {
    throw new Error(`${adapter.name} is not currently connected. Validate credentials first.`);
  }

  const token = decryptSecret(row.encrypted_token);
  const config = JSON.parse(row.config_json || '{}') as IntegrationConfigDTO;

  let syncResult: Awaited<ReturnType<typeof adapter.execute>>;
  try {
    syncResult = await adapter.execute({
      workspaceId: auth.workspace.id,
      projectId: project.id,
      projectName: project.name,
      projectType: project.project_type as 'Source Code',
      repositoryUrl: project.repository_url,
      repositoryBranch: project.repository_branch,
      targetUrl: project.target_url,
      allowedTargets: JSON.parse(project.allowed_targets_json || '[]'),
      extractDir: null,
      zipFilePath: null,
      token,
      providerConfig: config,
      assessmentConfig: { fetchOnly: true },
    });
  } catch (err) {
    const msg = redactSensitiveText(err instanceof Error ? err.message : 'Synchronization failed.');
    await db.run(
      'UPDATE integrations SET error_message = ?, updated_at = ? WHERE id = ?',
      msg,
      new Date().toISOString(),
      row.id
    );
    void logActivity({
      workspaceId: auth.workspace.id,
      userId: auth.user.id,
      userName: auth.user.name,
      action: 'integration.sync',
      resourceType: 'integration',
      resourceId: provider,
      result: 'failure',
      metadata: { projectId, error: msg },
    });
    throw new Error(msg);
  }

  const now = new Date().toISOString();
  const assessmentId = generateId('asmt');
  const targetDetail =
    config.repoOwner && config.repoName
      ? `${config.repoOwner}/${config.repoName}`
      : config.projectKey || config.deploymentSlug || config.organization || config.targetId || 'API Workspace';

  await withTransaction(async (tx) => {
    await tx.run(
      `INSERT INTO assessments (
        id, workspace_id, project_id, created_by, name, assessment_type, execution_mode, categories_json,
        target_summary, authorization_confirmed, authorized_by, configuration_json, status,
        progress_percent, is_demo, started_at, completed_at, created_at
      ) VALUES (?, ?, ?, ?, ?, 'API Provider Finding Retrieval', 'finding_retrieval', ?, ?, 1, ?, ?, 'completed', 100, 0, ?, ?, ?)`,
      assessmentId,
      auth.workspace.id,
      projectId,
      auth.user.id,
      `${adapter.name} Sync`,
      JSON.stringify([adapter.category, ...adapter.secondaryCategories].slice(0, 3)),
      `${adapter.name} (${targetDetail})`,
      auth.user.name,
      JSON.stringify({ provider, fetchOnly: true }),
      now,
      now,
      now
    );

    await tx.run(
      `INSERT INTO assessment_scanners (id, assessment_id, scanner_id, scanner_name, status, remote_scan_id, started_at, completed_at, findings_count, error_message)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      generateId('as'),
      assessmentId,
      provider,
      `${adapter.name} (Synced)`,
      syncResult.warnings.length > 0 ? 'partially_completed' : 'completed',
      syncResult.remoteScanId ?? null,
      now,
      now,
      syncResult.totalFetched,
      syncResult.warnings.length > 0 ? redactSensitiveText(syncResult.warnings.join(' | ').slice(0, 500)) : null
    );

    await tx.run(
      `UPDATE integrations SET last_sync_at = ?, last_imported_count = ?, error_message = NULL, updated_at = ? WHERE id = ?`,
      now,
      syncResult.totalFetched,
      now,
      row.id
    );

    await tx.run('UPDATE projects SET last_assessment_at = ?, updated_at = ? WHERE id = ?', now, now, projectId);
  });

  await upsertNormalizedFindings({
    workspaceId: auth.workspace.id,
    projectId,
    assessmentId,
    scannerId: provider,
    scannerName: `${adapter.name} (Retrieved)`,
    sourceOrigin: 'finding_retrieval',
    isDemo: false,
    rawFindings: syncResult.findings,
  });

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'integration.sync',
    resourceType: 'integration',
    resourceId: provider,
    result: 'success',
    metadata: { projectId, importedCount: syncResult.totalFetched, assessmentId },
  });

  return { importedCount: syncResult.totalFetched, assessmentId, warnings: syncResult.warnings };
}

export async function disconnectIntegration(auth: AuthContext, provider: IntegrationProvider): Promise<void> {
  const db = getDb();
  const now = new Date().toISOString();
  await db.run(
    `UPDATE integrations SET status = 'Disconnected', encrypted_token = NULL, error_message = NULL, updated_at = ?
     WHERE workspace_id = ? AND provider = ?`,
    now,
    auth.workspace.id,
    provider
  );
  await db.run(
    `UPDATE scanner_connections SET status = 'Not configured', connected = 0, error_details = 'Disconnected', last_checked_at = ?
     WHERE workspace_id = ? AND scanner_id = ?`,
    now,
    auth.workspace.id,
    provider
  );

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'integration.disconnect',
    resourceType: 'integration',
    resourceId: provider,
    result: 'success',
  });
}
