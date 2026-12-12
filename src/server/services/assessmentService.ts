import { EventEmitter } from 'node:events';
import { getDb, withTransaction } from '../db/database.ts';
import {
  getProviderAdapter,
  markProviderLastSuccess,
  refreshProviderStatus,
} from '../providers/registry.ts';
import type { ProviderAdapter } from '../providers/types.ts';
import { decryptSecret, generateId, redactSensitiveText } from '../security/crypto.ts';
import { logActivity } from './activityService.ts';
import type { AuthContext } from './authService.ts';
import { upsertNormalizedFindings } from './findingService.ts';
import { getProjectById } from './projectService.ts';
import {
  clearWorkspaceAssessmentPhases,
  getAssessmentScannerPhase,
  resolveAssessmentScannerStatusLabel,
  setProviderExecutionPhase,
} from './providerLifecycleState.ts';
import { getActiveProjectArchiveInfo } from './uploadService.ts';
import type {
  AssessmentDTO,
  AssessmentScannerProgressDTO,
  AssessmentStatus,
  CapabilityMode,
  FindingDTO,
  IntegrationConfigDTO,
  ProjectType,
  TestingCategory,
} from '../../shared/types.ts';

export const assessmentEvents = new EventEmitter();
assessmentEvents.setMaxListeners(100);

const activeControllers = new Map<string, AbortController>();

async function emitAssessmentUpdate(workspaceId: string, assessmentId: string): Promise<void> {
  const dto = await getAssessmentById(workspaceId, assessmentId);
  if (dto) {
    assessmentEvents.emit(`assessment:${assessmentId}`, dto);
    assessmentEvents.emit(`workspace:${workspaceId}`, dto);
  }
}

async function getAssessmentSummary(assessmentId: string) {
  const db = getDb();
  const rows = await db.all<{ detected_severity: string; cnt: number | string }>(
    `SELECT detected_severity, COUNT(*) as cnt
     FROM assessment_findings
     WHERE assessment_id = ?
     GROUP BY detected_severity`,
    assessmentId
  );

  const summary = {
    totalFindings: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  };

  for (const r of rows) {
    const cnt = Number(r.cnt);
    summary.totalFindings += cnt;
    if (r.detected_severity === 'Critical') summary.critical = cnt;
    else if (r.detected_severity === 'High') summary.high = cnt;
    else if (r.detected_severity === 'Medium') summary.medium = cnt;
    else if (r.detected_severity === 'Low') summary.low = cnt;
    else summary.informational += cnt;
  }
  return summary;
}

export async function listAssessments(workspaceId: string, projectId?: string): Promise<AssessmentDTO[]> {
  const db = getDb();
  const rows = projectId
    ? await db.all<{
        id: string;
        workspace_id: string;
        project_id: string;
        project_name: string;
        name: string;
        assessment_type: string;
        execution_mode: string;
        categories_json: string;
        target_summary: string;
        authorization_confirmed: number;
        authorized_by: string;
        status: AssessmentStatus;
        progress_percent: number;
        is_demo: number;
        started_at: string | null;
        completed_at: string | null;
        created_at: string;
        error_message: string | null;
      }>(
        `SELECT a.*, p.name as project_name
         FROM assessments a
         JOIN projects p ON p.id = a.project_id
         WHERE a.workspace_id = ? AND a.project_id = ? AND a.deleted_at IS NULL
         ORDER BY a.created_at DESC`,
        workspaceId,
        projectId
      )
    : await db.all<{
        id: string;
        workspace_id: string;
        project_id: string;
        project_name: string;
        name: string;
        assessment_type: string;
        execution_mode: string;
        categories_json: string;
        target_summary: string;
        authorization_confirmed: number;
        authorized_by: string;
        status: AssessmentStatus;
        progress_percent: number;
        is_demo: number;
        started_at: string | null;
        completed_at: string | null;
        created_at: string;
        error_message: string | null;
      }>(
        `SELECT a.*, p.name as project_name
         FROM assessments a
         JOIN projects p ON p.id = a.project_id
         WHERE a.workspace_id = ? AND a.deleted_at IS NULL
         ORDER BY a.created_at DESC`,
        workspaceId
      );

  const items: AssessmentDTO[] = [];
  for (const r of rows) {
    const scannerRows = await db.all<{
      scanner_id: string;
      scanner_name: string;
      status: AssessmentStatus;
      remote_scan_id: string | null;
      started_at: string | null;
      completed_at: string | null;
      findings_count: number;
      error_message: string | null;
    }>(
      `SELECT scanner_id, scanner_name, status, remote_scan_id, started_at, completed_at, findings_count, error_message
       FROM assessment_scanners
       WHERE assessment_id = ?`,
      r.id
    );

    const scanners: AssessmentScannerProgressDTO[] = scannerRows.map((s) => ({
      scannerId: s.scanner_id,
      scannerName: s.scanner_name,
      status: s.status,
      statusLabel: resolveAssessmentScannerStatusLabel(
        s.status,
        getAssessmentScannerPhase(r.id, s.scanner_id),
        s.error_message
      ),
      remoteScanId: s.remote_scan_id ?? null,
      startedAt: s.started_at,
      completedAt: s.completed_at,
      findingsCount: Number(s.findings_count),
      errorMessage: s.error_message,
    }));

    items.push({
      id: r.id,
      workspaceId: r.workspace_id,
      projectId: r.project_id,
      projectName: r.project_name,
      name: r.name,
      assessmentType: r.assessment_type,
      executionMode: (r.execution_mode || 'active_scan') as AssessmentDTO['executionMode'],
      categories: JSON.parse(r.categories_json || '[]') as TestingCategory[],
      targetSummary: r.target_summary,
      authorizationConfirmed: Number(r.authorization_confirmed) === 1,
      authorizedBy: r.authorized_by,
      status: r.status,
      progressPercent: Number(r.progress_percent),
      isDemo: Number(r.is_demo) === 1,
      startedAt: r.started_at,
      completedAt: r.completed_at,
      createdAt: r.created_at,
      summary: await getAssessmentSummary(r.id),
      scanners,
      errorMessage: r.error_message,
    });
  }

  return items;
}

export async function getAssessmentById(workspaceId: string, assessmentId: string): Promise<AssessmentDTO | null> {
  const db = getDb();
  const row = await db.get<{ status: AssessmentStatus; deleted_at: string | null }>(
    'SELECT status, deleted_at FROM assessments WHERE workspace_id = ? AND id = ?',
    workspaceId,
    assessmentId
  );
  if (!row || row.deleted_at) return null;
  if (row.status === 'running' && !activeControllers.has(assessmentId)) {
    await syncRunningRemoteScans(workspaceId, assessmentId);
  }
  const all = await listAssessments(workspaceId);
  return all.find((a) => a.id === assessmentId) ?? null;
}

function isServerlessExecution(): boolean {
  return Boolean(process.env.VERCEL || process.env.VERCEL_ENV || process.env.STP_SERVERLESS_EXECUTION === 'true');
}

async function syncRunningRemoteScans(workspaceId: string, assessmentId: string): Promise<void> {
  const db = getDb();
  const assessmentRow = await db.get<{
    id: string;
    project_id: string;
    created_by: string;
    authorized_by: string;
    configuration_json: string;
  }>(
    `SELECT id, project_id, created_by, authorized_by, configuration_json
     FROM assessments
     WHERE workspace_id = ? AND id = ? AND status = 'running'`,
    workspaceId,
    assessmentId
  );
  if (!assessmentRow) return;

  const project = await getProjectById(workspaceId, assessmentRow.project_id);
  if (!project) return;

  const scannerRows = await db.all<{
    scanner_id: string;
    scanner_name: string;
    status: AssessmentStatus;
    remote_scan_id: string | null;
  }>(
    `SELECT scanner_id, scanner_name, status, remote_scan_id
     FROM assessment_scanners
     WHERE assessment_id = ?`,
    assessmentId
  );

  const runningWithRemote = scannerRows.filter((s) => s.status === 'running' && s.remote_scan_id);
  if (runningWithRemote.length === 0) return;

  const archiveInfo = await getActiveProjectArchiveInfo(workspaceId, project.id);
  const baseConfig = JSON.parse(assessmentRow.configuration_json || '{}') as Record<string, unknown>;

  for (const sc of runningWithRemote) {
    const adapter = getProviderAdapter(sc.scanner_id);
    if (!adapter) continue;

    try {
      let token: string | undefined;
      let providerConfig: IntegrationConfigDTO = {};
      if (adapter.requiresToken) {
        const intRow = await db.get<{
          status: string;
          encrypted_token: string | null;
          config_json: string;
        }>(
          'SELECT status, encrypted_token, config_json FROM integrations WHERE workspace_id = ? AND provider = ?',
          workspaceId,
          sc.scanner_id
        );
        if (!intRow || !intRow.encrypted_token || intRow.status !== 'Connected') {
          throw new Error(`Provider ${adapter.name} is disconnected.`);
        }
        token = decryptSecret(intRow.encrypted_token);
        providerConfig = JSON.parse(intRow.config_json || '{}') as IntegrationConfigDTO;
      }

      const execResult = await adapter.execute({
        workspaceId,
        projectId: project.id,
        projectName: project.name,
        projectType: project.projectType,
        repositoryUrl: project.repositoryUrl,
        repositoryBranch: project.repositoryBranch,
        targetUrl: project.targetUrl,
        allowedTargets: project.allowedTargets,
        extractDir: archiveInfo?.extractDir ?? null,
        zipFilePath: archiveInfo?.zipFilePath ?? null,
        token,
        providerConfig,
        assessmentConfig: {
          ...baseConfig,
          resumeRemoteScanId: sc.remote_scan_id,
        },
      });

      if (execResult.deferredRemotePoll) {
        setProviderExecutionPhase(workspaceId, assessmentId, sc.scanner_id, 'Running');
        continue;
      }

      const sourceOrigin =
        adapter.capabilityMode === 'active_scan'
          ? 'api_scan'
          : adapter.capabilityMode === 'finding_retrieval'
          ? 'finding_retrieval'
          : 'vuln_intelligence';

      const savedCount = await upsertNormalizedFindings({
        workspaceId,
        projectId: project.id,
        assessmentId,
        scannerId: adapter.id,
        scannerName: adapter.name,
        sourceOrigin,
        isDemo: false,
        rawFindings: execResult.findings,
      });

      const scnEnd = new Date().toISOString();
      const hasWarnings = execResult.warnings.length > 0;
      const scnStatus: AssessmentStatus = hasWarnings ? 'partially_completed' : 'completed';
      setProviderExecutionPhase(workspaceId, assessmentId, sc.scanner_id, null);

      await db.run(
        `UPDATE assessment_scanners
         SET status = ?, completed_at = ?, findings_count = ?, error_message = ?
         WHERE assessment_id = ? AND scanner_id = ?`,
        scnStatus,
        scnEnd,
        savedCount,
        execResult.skippedReason
          ? redactSensitiveText(`Skipped: ${execResult.skippedReason}`.slice(0, 500))
          : hasWarnings
          ? redactSensitiveText(execResult.warnings.join(' | ').slice(0, 500))
          : null,
        assessmentId,
        sc.scanner_id
      );
      await markProviderLastSuccess(workspaceId, sc.scanner_id);
    } catch (err) {
      setProviderExecutionPhase(workspaceId, assessmentId, sc.scanner_id, null);
      const errMsg = redactSensitiveText(err instanceof Error ? err.message : 'Remote scan poll error');
      await db.run(
        `UPDATE assessment_scanners SET status = 'failed', completed_at = ?, error_message = ? WHERE assessment_id = ? AND scanner_id = ?`,
        new Date().toISOString(),
        errMsg,
        assessmentId,
        sc.scanner_id
      );
    }
  }

  const updatedScanners = await db.all<{ status: AssessmentStatus }>(
    'SELECT status FROM assessment_scanners WHERE assessment_id = ?',
    assessmentId
  );
  if (updatedScanners.some((s) => s.status === 'running' || s.status === 'queued')) {
    return;
  }

  const completedAt = new Date().toISOString();
  const succeededCount = updatedScanners.filter((s) => s.status === 'completed' || s.status === 'partially_completed').length;
  const partialCount = updatedScanners.filter((s) => s.status === 'partially_completed').length;
  const failedCount = updatedScanners.filter((s) => s.status === 'failed').length;

  let finalStatus: AssessmentStatus = 'completed';
  if (succeededCount === 0 && failedCount > 0) {
    finalStatus = 'failed';
  } else if ((succeededCount > 0 && failedCount > 0) || partialCount > 0) {
    finalStatus = 'partially_completed';
  }

  await db.run(
    `UPDATE assessments SET status = ?, progress_percent = 100, completed_at = ? WHERE id = ?`,
    finalStatus,
    completedAt,
    assessmentId
  );
  await db.run(
    `UPDATE assessment_jobs SET status = ?, finished_at = ? WHERE assessment_id = ?`,
    finalStatus,
    completedAt,
    assessmentId
  );
  await db.run(
    `UPDATE projects SET last_assessment_at = ?, updated_at = ? WHERE id = ?`,
    completedAt,
    completedAt,
    project.id
  );
}

export async function createAndQueueAssessment(
  auth: AuthContext,
  input: {
    projectId: string;
    name: string;
    categories: TestingCategory[];
    scannerIds: string[];
    authorizationConfirmed: boolean;
    configuration?: Record<string, unknown>;
  }
): Promise<AssessmentDTO> {
  const project = await getProjectById(auth.workspace.id, input.projectId);
  if (!project) {
    throw new Error('Selected project does not exist in this workspace.');
  }

  if (!input.authorizationConfirmed) {
    throw new Error('Explicit authorization confirmation is required before launching a security assessment or API lookup.');
  }

  if (!input.scannerIds.length) {
    throw new Error('Select at least one connected security provider or intelligence feed.');
  }

  const adapters: ProviderAdapter[] = [];
  for (const id of input.scannerIds) {
    const adapter = getProviderAdapter(id);
    if (!adapter) {
      throw new Error(`Unknown provider "${id}".`);
    }
    const status = await refreshProviderStatus(auth.workspace.id, id);
    if (status.status !== 'Available' && status.status !== 'Connected') {
      throw new Error(
        `Provider "${adapter.name}" cannot run because its verified status is "${status.status}".${
          status.errorDetails ? ` (${status.errorDetails})` : ''
        }`
      );
    }
    if (!adapter.supportedProjectTypes.includes(project.projectType)) {
      throw new Error(`Provider "${adapter.name}" does not support project type "${project.projectType}".`);
    }
    adapters.push(adapter);
  }

  const archiveInfo = await getActiveProjectArchiveInfo(auth.workspace.id, project.id);

  // Validate required inputs per provider capability before queueing
  for (const adapter of adapters) {
    if (adapter.id === 'osv' && !archiveInfo?.extractDir) {
      throw new Error(
        'OSV.dev vulnerability lookup requires an uploaded project ZIP containing bun.lock, package-lock.json, npm-shrinkwrap.json, package.json, requirements.txt, or go.mod.'
      );
    }
    if (adapter.id === 'gitguardian' && !input.configuration?.fetchOnly && !archiveInfo?.extractDir) {
      throw new Error(
        'GitGuardian active scan (/v1/multiscan) requires an uploaded project source ZIP archive.'
      );
    }
    if (adapter.id === 'aquilax' && !input.configuration?.fetchOnly) {
      if (!archiveInfo?.zipFilePath && !project.repositoryUrl && !project.targetUrl) {
        throw new Error(
          'AquilaX requires a project Repository URL, Web Target URL, or uploaded source ZIP archive.'
        );
      }
    }
  }

  const executionMode: CapabilityMode = adapters.some((a) => a.capabilityMode === 'active_scan')
    ? 'active_scan'
    : adapters.some((a) => a.capabilityMode === 'finding_retrieval')
    ? 'finding_retrieval'
    : 'vuln_intelligence';

  const assessmentId = generateId('asmt');
  const jobId = generateId('job');
  const now = new Date().toISOString();
  const targetSummary = project.targetUrl
    ? `${project.name} (${project.targetUrl})`
    : project.repositoryUrl
    ? `${project.name} (${project.repositoryUrl})`
    : `${project.name} (API / ZIP Workspace)`;

  await withTransaction(async (tx) => {
    await tx.run(
      `INSERT INTO assessments (
        id, workspace_id, project_id, created_by, name, assessment_type, execution_mode, categories_json,
        target_summary, authorization_confirmed, authorized_by, configuration_json,
        status, progress_percent, is_demo, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 'queued', 0, 0, ?)`,
      assessmentId,
      auth.workspace.id,
      project.id,
      auth.user.id,
      input.name.trim(),
      input.categories.join(', ') ||
        (executionMode === 'active_scan'
          ? 'API Security Scan'
          : executionMode === 'finding_retrieval'
          ? 'API Findings Retrieval'
          : 'Vulnerability Intelligence Lookup'),
      executionMode,
      JSON.stringify(input.categories),
      targetSummary,
      auth.user.name,
      JSON.stringify(input.configuration ?? {}),
      now
    );

    for (const adapter of adapters) {
      await tx.run(
        `INSERT INTO assessment_scanners (id, assessment_id, scanner_id, scanner_name, status)
         VALUES (?, ?, ?, ?, 'queued')`,
        generateId('as'),
        assessmentId,
        adapter.id,
        adapter.name
      );
    }

    await tx.run(
      `INSERT INTO assessment_jobs (id, assessment_id, workspace_id, status, queued_at)
       VALUES (?, ?, ?, 'queued', ?)`,
      jobId,
      assessmentId,
      auth.workspace.id,
      now
    );
  });

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'assessment.create',
    resourceType: 'assessment',
    resourceId: assessmentId,
    result: 'success',
    metadata: { projectId: project.id, executionMode, providers: adapters.map((a) => a.id) },
  });

  const jobParams = {
    workspaceId: auth.workspace.id,
    projectId: project.id,
    projectName: project.name,
    projectType: project.projectType,
    repositoryUrl: project.repositoryUrl,
    repositoryBranch: project.repositoryBranch,
    assessmentId,
    jobId,
    extractDir: archiveInfo?.extractDir ?? null,
    zipFilePath: archiveInfo?.zipFilePath ?? null,
    targetUrl: project.targetUrl,
    allowedTargets: project.allowedTargets,
    scannerIds: adapters.map((a) => a.id),
    configuration: input.configuration ?? {},
    userId: auth.user.id,
    userName: auth.user.name,
  };

  if (isServerlessExecution()) {
    await runAssessmentJob({
      ...jobParams,
      configuration: { ...jobParams.configuration, submitOnly: true },
    });
  } else {
    setImmediate(() => {
      void runAssessmentJob(jobParams);
    });
  }

  const created = await getAssessmentById(auth.workspace.id, assessmentId);
  if (!created) throw new Error('Failed to load queued assessment.');
  return created;
}

async function runAssessmentJob(params: {
  workspaceId: string;
  projectId: string;
  projectName: string;
  projectType: ProjectType;
  repositoryUrl: string | null;
  repositoryBranch: string | null;
  assessmentId: string;
  jobId: string;
  extractDir: string | null;
  zipFilePath: string | null;
  targetUrl: string | null;
  allowedTargets: string[];
  scannerIds: string[];
  configuration: Record<string, unknown>;
  userId: string;
  userName: string;
}): Promise<void> {
  const db = getDb();
  const controller = new AbortController();
  activeControllers.set(params.assessmentId, controller);

  const startedAt = new Date().toISOString();
  await db.run(
    `UPDATE assessments SET status = 'running', started_at = ?, progress_percent = 5 WHERE id = ?`,
    startedAt,
    params.assessmentId
  );
  await db.run(
    `UPDATE assessment_jobs SET status = 'running', started_at = ?, worker_pid = ? WHERE id = ?`,
    startedAt,
    process.pid,
    params.jobId
  );
  await emitAssessmentUpdate(params.workspaceId, params.assessmentId);

  let succeededCount = 0;
  let partialCount = 0;
  let failedCount = 0;
  const total = params.scannerIds.length;

  for (let idx = 0; idx < total; idx++) {
    if (controller.signal.aborted) {
      break;
    }

    const providerId = params.scannerIds[idx];
    const adapter = getProviderAdapter(providerId);
    if (!adapter) {
      failedCount += 1;
      continue;
    }

    const scnStart = new Date().toISOString();
    setProviderExecutionPhase(params.workspaceId, params.assessmentId, providerId, 'Running');
    await db.run(
      `UPDATE assessment_scanners SET status = 'running', started_at = ? WHERE assessment_id = ? AND scanner_id = ?`,
      scnStart,
      params.assessmentId,
      providerId
    );
    await emitAssessmentUpdate(params.workspaceId, params.assessmentId);

    try {
      let token: string | undefined;
      let providerConfig: IntegrationConfigDTO = {};

      if (adapter.requiresToken) {
        const intRow = await db.get<{
          status: string;
          encrypted_token: string | null;
          config_json: string;
        }>(
          'SELECT status, encrypted_token, config_json FROM integrations WHERE workspace_id = ? AND provider = ?',
          params.workspaceId,
          providerId
        );
        if (!intRow || !intRow.encrypted_token || intRow.status !== 'Connected') {
          throw new Error(`Configure and validate ${adapter.name} credentials in Integrations before execution.`);
        }
        token = decryptSecret(intRow.encrypted_token);
        providerConfig = JSON.parse(intRow.config_json || '{}') as IntegrationConfigDTO;
      }

      // If running EPSS or KEV standalone without explicit CVEs in request, collect existing project CVEs
      const effectiveAssessmentConfig = { ...params.configuration };
      if (
        (providerId === 'epss' || providerId === 'kev') &&
        !Array.isArray(effectiveAssessmentConfig.cves) &&
        typeof effectiveAssessmentConfig.cve !== 'string'
      ) {
        const cveRows = await db.all<{ cve_reference: string }>(
          `SELECT DISTINCT cve_reference FROM findings
           WHERE workspace_id = ? AND project_id = ? AND cve_reference IS NOT NULL AND cve_reference != ''`,
          params.workspaceId,
          params.projectId
        );
        if (cveRows.length > 0) {
          effectiveAssessmentConfig.cves = cveRows.map((r) => r.cve_reference);
        }
      }

      const timeoutMs = Number.parseInt(process.env.STP_SCAN_TIMEOUT_MS || '150000', 10);
      const timer = setTimeout(() => controller.abort(), Number.isFinite(timeoutMs) ? timeoutMs : 150000);
      let execResult;
      try {
        execResult = await adapter.execute({
          workspaceId: params.workspaceId,
          projectId: params.projectId,
          projectName: params.projectName,
          projectType: params.projectType,
          repositoryUrl: params.repositoryUrl,
          repositoryBranch: params.repositoryBranch,
          targetUrl: params.targetUrl,
          allowedTargets: params.allowedTargets,
          extractDir: params.extractDir,
          zipFilePath: params.zipFilePath,
          token,
          providerConfig,
          assessmentConfig: effectiveAssessmentConfig,
          signal: controller.signal,
          onProgress: (info) => {
            if (info.phase === 'submitted') {
              setProviderExecutionPhase(params.workspaceId, params.assessmentId, providerId, 'Scan Submitted');
            } else if (info.phase === 'running') {
              setProviderExecutionPhase(params.workspaceId, params.assessmentId, providerId, 'Running');
            }
            if (info.remoteScanId) {
              void db
                .run(
                  'UPDATE assessment_scanners SET remote_scan_id = ? WHERE assessment_id = ? AND scanner_id = ?',
                  info.remoteScanId,
                  params.assessmentId,
                  providerId
                )
                .then(() => emitAssessmentUpdate(params.workspaceId, params.assessmentId));
            } else if (info.phase) {
              void emitAssessmentUpdate(params.workspaceId, params.assessmentId);
            }
          },
        });
      } finally {
        clearTimeout(timer);
      }

      if (execResult.deferredRemotePoll) {
        setProviderExecutionPhase(params.workspaceId, params.assessmentId, providerId, 'Scan Submitted');
        await db.run(
          `UPDATE assessment_scanners
           SET status = 'running', remote_scan_id = COALESCE(?, remote_scan_id)
           WHERE assessment_id = ? AND scanner_id = ?`,
          execResult.remoteScanId ?? null,
          params.assessmentId,
          providerId
        );
      } else {
        const sourceOrigin =
          adapter.capabilityMode === 'active_scan'
            ? effectiveAssessmentConfig.fetchOnly
              ? 'finding_retrieval'
              : 'api_scan'
            : adapter.capabilityMode === 'finding_retrieval'
            ? 'finding_retrieval'
            : 'vuln_intelligence';

        const savedCount = await upsertNormalizedFindings({
          workspaceId: params.workspaceId,
          projectId: params.projectId,
          assessmentId: params.assessmentId,
          scannerId: adapter.id,
          scannerName: adapter.name,
          sourceOrigin,
          isDemo: false,
          rawFindings: execResult.findings,
        });

        const scnEnd = new Date().toISOString();
        const hasWarnings = execResult.warnings.length > 0;
        const scnStatus: AssessmentStatus = hasWarnings ? 'partially_completed' : 'completed';
        const warningText = execResult.skippedReason
          ? redactSensitiveText(`Skipped: ${execResult.skippedReason}`.slice(0, 500))
          : hasWarnings
          ? redactSensitiveText(execResult.warnings.join(' | ').slice(0, 500))
          : null;
        setProviderExecutionPhase(params.workspaceId, params.assessmentId, providerId, null);

        await db.run(
          `UPDATE assessment_scanners
           SET status = ?, completed_at = ?, findings_count = ?, remote_scan_id = COALESCE(?, remote_scan_id),
               error_message = ?
           WHERE assessment_id = ? AND scanner_id = ?`,
          scnStatus,
          scnEnd,
          savedCount,
          execResult.remoteScanId ?? null,
          warningText,
          params.assessmentId,
          providerId
        );

        if (!execResult.skippedReason) {
          await markProviderLastSuccess(params.workspaceId, providerId);
        }
        succeededCount += 1;
        if (hasWarnings) partialCount += 1;
      }
    } catch (err) {
      failedCount += 1;
      setProviderExecutionPhase(params.workspaceId, params.assessmentId, providerId, null);
      const errMsg = redactSensitiveText(err instanceof Error ? err.message : 'Provider execution error');
      const scnEnd = new Date().toISOString();
      await db.run(
        `UPDATE assessment_scanners SET status = ?, completed_at = ?, error_message = ? WHERE assessment_id = ? AND scanner_id = ?`,
        controller.signal.aborted ? 'cancelled' : 'failed',
        scnEnd,
        errMsg,
        params.assessmentId,
        providerId
      );
    }

    const progress = Math.min(95, Math.round(((idx + 1) / total) * 90) + 5);
    await db.run('UPDATE assessments SET progress_percent = ? WHERE id = ?', progress, params.assessmentId);
    await emitAssessmentUpdate(params.workspaceId, params.assessmentId);
  }

  activeControllers.delete(params.assessmentId);

  const pendingScanners = await db.all<{ status: AssessmentStatus }>(
    `SELECT status FROM assessment_scanners WHERE assessment_id = ? AND status IN ('queued', 'running')`,
    params.assessmentId
  );

  if (pendingScanners.length > 0 && !controller.signal.aborted) {
    await db.run(
      `UPDATE assessments SET status = 'running', progress_percent = 35 WHERE id = ?`,
      params.assessmentId
    );
    await emitAssessmentUpdate(params.workspaceId, params.assessmentId);
    return;
  }

  clearWorkspaceAssessmentPhases(params.workspaceId, params.assessmentId);

  const completedAt = new Date().toISOString();
  let finalStatus: AssessmentStatus = 'completed';
  if (controller.signal.aborted) {
    finalStatus = 'cancelled';
  } else if (succeededCount === 0 && failedCount > 0) {
    finalStatus = 'failed';
  } else if ((succeededCount > 0 && failedCount > 0) || partialCount > 0) {
    finalStatus = 'partially_completed';
  }

  await db.run(
    `UPDATE assessments SET status = ?, progress_percent = 100, completed_at = ? WHERE id = ?`,
    finalStatus,
    completedAt,
    params.assessmentId
  );
  await db.run(
    `UPDATE assessment_jobs SET status = ?, finished_at = ? WHERE id = ?`,
    finalStatus,
    completedAt,
    params.jobId
  );
  await db.run(
    `UPDATE projects SET last_assessment_at = ?, updated_at = ? WHERE id = ?`,
    completedAt,
    completedAt,
    params.projectId
  );

  void logActivity({
    workspaceId: params.workspaceId,
    userId: params.userId,
    userName: params.userName,
    action: 'assessment.finished',
    resourceType: 'assessment',
    resourceId: params.assessmentId,
    result: finalStatus === 'failed' ? 'failure' : 'success',
    metadata: { status: finalStatus, succeededCount, failedCount },
  });

  await emitAssessmentUpdate(params.workspaceId, params.assessmentId);
}


export async function deleteAssessment(auth: AuthContext, assessmentId: string): Promise<void> {
  const db = getDb();
  const existing = await db.get<{ status: AssessmentStatus; deleted_at: string | null }>(
    'SELECT status, deleted_at FROM assessments WHERE workspace_id = ? AND id = ?',
    auth.workspace.id,
    assessmentId
  );
  if (!existing || existing.deleted_at) throw new Error('Assessment not found.');
  if (existing.status === 'queued' || existing.status === 'running') {
    throw new Error('Cancel or wait for the assessment to finish before deleting it.');
  }
  const deletedAt = new Date().toISOString();
  const result = await db.run(
    `UPDATE assessments
     SET deleted_at = ?
     WHERE workspace_id = ? AND id = ? AND deleted_at IS NULL
       AND status NOT IN ('queued', 'running')`,
    deletedAt,
    auth.workspace.id,
    assessmentId
  );
  if (result.changes !== 1) {
    throw new Error('Assessment is active or has already been deleted. Cancel or wait for it to finish before deleting it.');
  }
  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'assessment.delete',
    resourceType: 'assessment',
    resourceId: assessmentId,
    result: 'success',
    metadata: { dataRetained: true },
  });
}

export async function clearAssessmentHistory(auth: AuthContext): Promise<{ deletedCount: number; activeCount: number }> {
  const db = getDb();
  const active = await db.get<{ cnt: number | string }>(
    "SELECT COUNT(*) AS cnt FROM assessments WHERE workspace_id = ? AND deleted_at IS NULL AND status IN ('queued', 'running')",
    auth.workspace.id
  );
  const result = await db.run(
    "UPDATE assessments SET deleted_at = ? WHERE workspace_id = ? AND deleted_at IS NULL AND status NOT IN ('queued', 'running')",
    new Date().toISOString(),
    auth.workspace.id
  );
  const deletedCount = Number(result.changes ?? 0);
  const activeCount = Number(active?.cnt ?? 0);
  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'assessment.history.clear',
    resourceType: 'assessment_history',
    resourceId: auth.workspace.id,
    result: 'success',
    metadata: { deletedCount, activeCount, dataRetained: true },
  });
  return { deletedCount, activeCount };
}

export async function cancelAssessment(auth: AuthContext, assessmentId: string): Promise<AssessmentDTO> {
  const existing = await getAssessmentById(auth.workspace.id, assessmentId);
  if (!existing) throw new Error('Assessment not found.');
  if (existing.status !== 'queued' && existing.status !== 'running') {
    throw new Error('Only queued or running assessments can be cancelled.');
  }

  const controller = activeControllers.get(assessmentId);
  if (controller) {
    controller.abort();
  }
  clearWorkspaceAssessmentPhases(auth.workspace.id, assessmentId);

  const now = new Date().toISOString();
  const db = getDb();
  await db.run(
    `UPDATE assessments SET status = 'cancelled', completed_at = ?, progress_percent = 100 WHERE id = ? AND workspace_id = ?`,
    now,
    assessmentId,
    auth.workspace.id
  );
  await db.run(
    `UPDATE assessment_scanners SET status = 'cancelled', completed_at = ? WHERE assessment_id = ? AND status IN ('queued', 'running')`,
    now,
    assessmentId
  );

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'assessment.cancel',
    resourceType: 'assessment',
    resourceId: assessmentId,
    result: 'success',
  });

  await emitAssessmentUpdate(auth.workspace.id, assessmentId);
  const refreshed = await getAssessmentById(auth.workspace.id, assessmentId);
  if (!refreshed) throw new Error('Assessment not found after cancellation.');
  return refreshed;
}

export async function compareAssessments(workspaceId: string, baselineId: string, currentId: string) {
  const baseline = await getAssessmentById(workspaceId, baselineId);
  const current = await getAssessmentById(workspaceId, currentId);
  if (!baseline || !current) {
    throw new Error('Both baseline and target assessments must exist in the workspace.');
  }
  if (baseline.projectId !== current.projectId) {
    throw new Error('Assessments must belong to the same project to perform a reliable comparison.');
  }

  const db = getDb();
  const fetchFindings = (asmtId: string) =>
    db.all<{
      id: string;
      fingerprint: string;
      workspace_id: string;
      project_id: string;
      project_name: string;
      assessment_id: string;
      assessment_name: string;
      scanner_id: string;
      scanner_name: string;
      source_origin: FindingDTO['sourceOrigin'];
      title: string;
      severity: FindingDTO['severity'];
      detected_severity: FindingDTO['severity'];
      confidence: FindingDTO['confidence'];
      category: string;
      affected_component: string;
      line_number: number | null;
      description: string;
      technical_evidence: string;
      remediation_guidance: string;
      cve_reference: string | null;
      cwe_reference: string | null;
      epss_score: number | null;
      epss_percentile: number | null;
      is_kev: number;
      kev_due_date: string | null;
      kev_ransomware_use: string | null;
      status: FindingDTO['status'];
      assigned_to: string | null;
      is_demo: number;
      first_detected_at: string;
      last_detected_at: string;
      created_at: string;
      updated_at: string;
    }>(
      `SELECT f.*, af.detected_severity, p.name as project_name, a.name as assessment_name
       FROM assessment_findings af
       JOIN findings f ON f.id = af.finding_id
       JOIN projects p ON p.id = f.project_id
       JOIN assessments a ON a.id = af.assessment_id
       WHERE af.assessment_id = ? AND f.workspace_id = ?`,
      asmtId,
      workspaceId
    );

  const [baseRows, currRows] = await Promise.all([fetchFindings(baselineId), fetchFindings(currentId)]);

  const toDto = (r: (typeof baseRows)[number]): FindingDTO => ({
    id: r.id,
    fingerprint: r.fingerprint,
    workspaceId: r.workspace_id,
    projectId: r.project_id,
    projectName: r.project_name,
    assessmentId: r.assessment_id,
    assessmentName: r.assessment_name,
    scannerId: r.scanner_id,
    scannerName: r.scanner_name,
    sourceOrigin: r.source_origin,
    title: r.title,
    severity: r.detected_severity,
    confidence: r.confidence,
    category: r.category,
    affectedComponent: r.affected_component,
    lineNumber: r.line_number !== null && r.line_number !== undefined ? Number(r.line_number) : null,
    description: r.description,
    technicalEvidence: r.technical_evidence,
    remediationGuidance: r.remediation_guidance,
    cveReference: r.cve_reference,
    cweReference: r.cwe_reference,
    epssScore: r.epss_score !== null && r.epss_score !== undefined ? Number(r.epss_score) : null,
    epssPercentile: r.epss_percentile !== null && r.epss_percentile !== undefined ? Number(r.epss_percentile) : null,
    isKev: Number(r.is_kev ?? 0) === 1,
    kevDueDate: r.kev_due_date ?? null,
    kevRansomwareUse: r.kev_ransomware_use ?? null,
    status: r.status,
    assignedTo: r.assigned_to,
    isDemo: Number(r.is_demo) === 1,
    firstDetectedAt: r.first_detected_at,
    lastDetectedAt: r.last_detected_at,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  });

  const baseMap = new Map(baseRows.map((r) => [r.fingerprint, r]));
  const currMap = new Map(currRows.map((r) => [r.fingerprint, r]));

  const newFindings: FindingDTO[] = [];
  const fixedFindings: FindingDTO[] = [];
  const persistentFindings: FindingDTO[] = [];
  const changedFindings: Array<{ finding: FindingDTO; previousSeverity: string; currentSeverity: string }> = [];

  for (const [fp, curr] of currMap.entries()) {
    const prev = baseMap.get(fp);
    if (!prev) {
      newFindings.push(toDto(curr));
    } else if (prev.detected_severity !== curr.detected_severity) {
      changedFindings.push({
        finding: toDto(curr),
        previousSeverity: prev.detected_severity,
        currentSeverity: curr.detected_severity,
      });
    } else {
      persistentFindings.push(toDto(curr));
    }
  }

  for (const [fp, prev] of baseMap.entries()) {
    if (!currMap.has(fp)) {
      fixedFindings.push(toDto(prev));
    }
  }

  const baseScanners = new Set(
    baseline.scanners
      .filter((s) => s.status === 'completed' || s.status === 'partially_completed')
      .map((s) => s.scannerId)
  );
  const currScanners = new Set(
    current.scanners
      .filter((s) => s.status === 'completed' || s.status === 'partially_completed')
      .map((s) => s.scannerId)
  );
  const caveats: string[] = [];

  for (const sId of baseScanners) {
    if (!currScanners.has(sId)) {
      caveats.push(
        `Provider "${sId}" completed in the baseline run but did not complete in the target run; absent findings from that provider cannot be confirmed as remediated.`
      );
    }
  }
  if (current.status !== 'completed') {
    caveats.push(`Target assessment status is "${current.status}", so comparison results may be incomplete.`);
  }

  return {
    baseline,
    current,
    summary: {
      newCount: newFindings.length,
      fixedCount: fixedFindings.length,
      persistentCount: persistentFindings.length,
      changedCount: changedFindings.length,
    },
    newFindings,
    fixedFindings,
    persistentFindings,
    changedFindings,
    caveats,
  };
}
