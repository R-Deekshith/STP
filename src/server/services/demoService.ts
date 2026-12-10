import { getDb, withTransaction } from '../db/database.ts';
import { syncProviderRegistryTable } from '../providers/registry.ts';
import { generateId } from '../security/crypto.ts';
import { logActivity } from './activityService.ts';
import type { AuthContext } from './authService.ts';
import { upsertNormalizedFindings } from './findingService.ts';

export async function loadDemoWorkspaceData(
  auth: AuthContext
): Promise<{ projectId: string; assessmentId: string; findingsCount: number }> {
  const db = getDb();
  const existing = await db.get<{ id: string }>(
    'SELECT id FROM projects WHERE workspace_id = ? AND is_demo = 1 LIMIT 1',
    auth.workspace.id
  );

  if (existing) {
    throw new Error('Demo dataset is already loaded in this workspace. Clear it before reloading.');
  }

  await syncProviderRegistryTable();
  const now = new Date().toISOString();
  const projectId = generateId('prj');
  const assessmentId = generateId('asmt');

  await withTransaction(async (tx) => {
    await tx.run(
      `INSERT INTO projects (
        id, workspace_id, owner_id, name, description, project_type,
        repository_url, repository_branch, scope_notes, allowed_targets_json,
        status, is_demo, last_assessment_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'Source Code', 'https://github.com/example-org/payment-gateway-demo', 'main',
        'Sample training project labeled Demo Mode for UI evaluation.', '[]', 'active', 1, ?, ?, ?)`,
      projectId,
      auth.workspace.id,
      auth.user.id,
      '[DEMO] Payment Gateway Service',
      'Sample microservice dataset for exploring STP API orchestration, EPSS/KEV enrichment, triage, and reports.',
      now,
      now,
      now
    );

    await tx.run(
      `INSERT INTO assessments (
        id, workspace_id, project_id, created_by, name, assessment_type, execution_mode, categories_json,
        target_summary, authorization_confirmed, authorized_by, configuration_json, status,
        progress_percent, is_demo, started_at, completed_at, created_at
      ) VALUES (?, ?, ?, ?, ?, 'Demo Dataset', 'demo', '["SAST","SCA","Secret Detection"]',
        '[DEMO] Sample Payment Gateway', 1, ?, '{"demo":true}', 'completed', 100, 1, ?, ?, ?)`,
      assessmentId,
      auth.workspace.id,
      projectId,
      auth.user.id,
      '[DEMO] Sample Provider Dataset',
      auth.user.name,
      now,
      now,
      now
    );

    await tx.run(
      `INSERT INTO assessment_scanners (id, assessment_id, scanner_id, scanner_name, status, started_at, completed_at, findings_count)
       VALUES (?, ?, 'aquilax', '[DEMO] Sample AppSec Provider', 'completed', ?, ?, 3)`,
      generateId('as'),
      assessmentId,
      now,
      now
    );
  });

  const count = await upsertNormalizedFindings({
    workspaceId: auth.workspace.id,
    projectId,
    assessmentId,
    scannerId: 'aquilax',
    scannerName: '[DEMO] Sample AppSec Provider',
    sourceOrigin: 'demo',
    isDemo: true,
    rawFindings: [
      {
        ruleId: 'DEMO-SQLI-01',
        title: '[DEMO] Unparameterized SQL query construction in ledger lookup',
        severity: 'Critical',
        confidence: 'High',
        category: 'SAST',
        affectedComponent: 'src/routes/ledger.ts',
        lineNumber: 42,
        description: 'Sample finding demonstrating SQL injection triage and remediation tracking.',
        technicalEvidence: 'Line 42: db.query(`SELECT * FROM transactions WHERE id = ${req.params.id}`)',
        remediationGuidance: 'Use parameterized placeholders ($1 / ?) and validate input types.',
        cweReference: 'CWE-89',
      },
      {
        ruleId: 'DEMO-CVE-44228',
        title: '[DEMO] log4j-core@2.14.1: Remote Code Execution in JNDI Lookup',
        severity: 'Critical',
        confidence: 'High',
        category: 'SCA',
        affectedComponent: 'pom.xml (Maven:org.apache.logging.log4j:log4j-core@2.14.1)',
        lineNumber: 19,
        description: 'Sample CVE finding illustrating FIRST EPSS and CISA KEV intelligence enrichment.',
        technicalEvidence: 'Advisory CVE-2021-44228 matched in sample manifest.',
        remediationGuidance: 'Upgrade log4j-core to 2.17.1 or later.',
        cveReference: 'CVE-2021-44228',
        cweReference: 'CWE-502',
        epssScore: 0.943,
        epssPercentile: 0.999,
        isKev: true,
        kevDueDate: '2021-12-24',
        kevRansomwareUse: 'Known',
      },
      {
        ruleId: 'DEMO-DOCKER-03',
        title: '[DEMO] Container image runs without non-root USER instruction',
        severity: 'Medium',
        confidence: 'Medium',
        category: 'Container Security',
        affectedComponent: 'Dockerfile',
        lineNumber: 1,
        description: 'Sample container configuration finding.',
        technicalEvidence: 'No USER directive present in Dockerfile.',
        remediationGuidance: 'Add a non-privileged user before ENTRYPOINT.',
        cweReference: 'CWE-250',
      },
    ],
  });

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'workspace.load_demo_data',
    resourceType: 'workspace',
    resourceId: auth.workspace.id,
    result: 'success',
    metadata: { findingsCount: count },
  });

  return { projectId, assessmentId, findingsCount: count };
}

export async function clearDemoWorkspaceData(auth: AuthContext): Promise<{ deletedProjects: number }> {
  const result = await withTransaction(async (tx) => {
    await tx.run('DELETE FROM reports WHERE workspace_id = ? AND is_demo = 1', auth.workspace.id);
    await tx.run('DELETE FROM findings WHERE workspace_id = ? AND is_demo = 1', auth.workspace.id);
    await tx.run('DELETE FROM assessments WHERE workspace_id = ? AND is_demo = 1', auth.workspace.id);
    const prjRes = await tx.run('DELETE FROM projects WHERE workspace_id = ? AND is_demo = 1', auth.workspace.id);
    return Number(prjRes.changes);
  });

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'workspace.clear_demo_data',
    resourceType: 'workspace',
    resourceId: auth.workspace.id,
    result: 'success',
    metadata: { deletedProjects: result },
  });

  return { deletedProjects: result };
}
