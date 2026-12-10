import crypto from 'node:crypto';
import { getDb, withTransaction } from '../db/database.ts';
import type { RawProviderFinding } from '../providers/types.ts';
import { generateId, redactSensitiveText } from '../security/crypto.ts';
import { logActivity } from './activityService.ts';
import type { AuthContext } from './authService.ts';
import type {
  FindingDTO,
  FindingEventDTO,
  FindingStatus,
  RemediationNoteDTO,
  SeverityLevel,
} from '../../shared/types.ts';

export function computeFindingFingerprint(params: {
  projectId: string;
  scannerId: string;
  ruleId: string;
  affectedComponent: string;
  occurrenceIndex: number;
}): string {
  const normalizedComponent = params.affectedComponent.replace(/\\/g, '/').trim().toLowerCase();
  const payload = `${params.projectId}|${params.scannerId}|${params.ruleId}|${normalizedComponent}|#${params.occurrenceIndex}`;
  return crypto.createHash('sha256').update(payload).digest('hex').slice(0, 32);
}

export async function upsertNormalizedFindings(params: {
  workspaceId: string;
  projectId: string;
  assessmentId: string;
  scannerId: string;
  scannerName: string;
  sourceOrigin: 'api_scan' | 'finding_retrieval' | 'vuln_intelligence' | 'demo';
  isDemo: boolean;
  rawFindings: RawProviderFinding[];
}): Promise<number> {
  if (params.rawFindings.length === 0) return 0;
  const now = new Date().toISOString();

  return withTransaction(async (tx) => {
    let insertedOrUpdated = 0;
    const occurrenceCounter = new Map<string, number>();

    for (const raw of params.rawFindings) {
      const occKey = `${raw.ruleId}|${raw.affectedComponent.replace(/\\/g, '/').trim().toLowerCase()}`;
      const occIndex = occurrenceCounter.get(occKey) ?? 0;
      occurrenceCounter.set(occKey, occIndex + 1);

      const fingerprint = computeFindingFingerprint({
        projectId: params.projectId,
        scannerId: params.scannerId,
        ruleId: raw.ruleId,
        affectedComponent: raw.affectedComponent,
        occurrenceIndex: occIndex,
      });

      const safeTitle = redactSensitiveText(raw.title).slice(0, 300);
      const safeComponent = redactSensitiveText(raw.affectedComponent);
      const safeDescription = redactSensitiveText(raw.description);
      const safeEvidence = redactSensitiveText(raw.technicalEvidence);
      const safeRemediation = redactSensitiveText(raw.remediationGuidance);
      const existing = await tx.get<{ id: string; status: string; severity: string }>(
        'SELECT id, status, severity FROM findings WHERE workspace_id = ? AND project_id = ? AND fingerprint = ?',
        params.workspaceId,
        params.projectId,
        fingerprint
      );

      let findingId: string;
      if (existing) {
        findingId = existing.id;
        await tx.run(
          `UPDATE findings SET
            assessment_id = ?, severity = ?, confidence = ?, line_number = ?, description = ?, technical_evidence = ?,
            remediation_guidance = ?, cve_reference = COALESCE(?, cve_reference), cwe_reference = COALESCE(?, cwe_reference),
            epss_score = COALESCE(?, epss_score), epss_percentile = COALESCE(?, epss_percentile),
            is_kev = CASE WHEN ? = 1 THEN 1 ELSE is_kev END,
            kev_due_date = COALESCE(?, kev_due_date),
            kev_ransomware_use = COALESCE(?, kev_ransomware_use),
            last_detected_at = ?, updated_at = ?
           WHERE id = ?`,
          params.assessmentId,
          raw.severity,
          raw.confidence,
          raw.lineNumber,
          safeDescription,
          safeEvidence,
          safeRemediation,
          raw.cveReference ?? null,
          raw.cweReference ?? null,
          raw.epssScore ?? null,
          raw.epssPercentile ?? null,
          raw.isKev ? 1 : 0,
          raw.kevDueDate ?? null,
          raw.kevRansomwareUse ?? null,
          now,
          now,
          findingId
        );

        if (existing.severity !== raw.severity) {
          await tx.run(
            `INSERT INTO finding_events (id, workspace_id, finding_id, actor_id, actor_name, event_type, old_value, new_value, created_at)
             VALUES (?, ?, ?, NULL, ?, 'severity_changed', ?, ?, ?)`,
            generateId('fev'),
            params.workspaceId,
            findingId,
            params.scannerName,
            existing.severity,
            raw.severity,
            now
          );
        }
      } else {
        findingId = generateId('fnd');
        await tx.run(
          `INSERT INTO findings (
            id, fingerprint, workspace_id, project_id, assessment_id, scanner_id, scanner_name,
            source_origin, title, severity, confidence, category, affected_component, line_number,
            description, technical_evidence, remediation_guidance, cve_reference, cwe_reference,
            epss_score, epss_percentile, is_kev, kev_due_date, kev_ransomware_use,
            status, is_demo, first_detected_at, last_detected_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?, ?, ?)`,
          findingId,
          fingerprint,
          params.workspaceId,
          params.projectId,
          params.assessmentId,
          params.scannerId,
          params.scannerName,
          params.sourceOrigin,
          safeTitle,
          raw.severity,
          raw.confidence,
          raw.category,
          safeComponent,
          raw.lineNumber,
          safeDescription,
          safeEvidence,
          safeRemediation,
          raw.cveReference ?? null,
          raw.cweReference ?? null,
          raw.epssScore ?? null,
          raw.epssPercentile ?? null,
          raw.isKev ? 1 : 0,
          raw.kevDueDate ?? null,
          raw.kevRansomwareUse ?? null,
          params.isDemo ? 1 : 0,
          now,
          now,
          now,
          now
        );

        await tx.run(
          `INSERT INTO finding_events (id, workspace_id, finding_id, actor_id, actor_name, event_type, old_value, new_value, created_at)
           VALUES (?, ?, ?, NULL, ?, 'detected', NULL, ?, ?)`,
          generateId('fev'),
          params.workspaceId,
          findingId,
          params.scannerName,
          raw.severity,
          now
        );
      }

      await tx.run(
        `INSERT INTO assessment_findings (assessment_id, finding_id, detected_severity, detected_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(assessment_id, finding_id) DO UPDATE SET
           detected_severity = excluded.detected_severity,
           detected_at = excluded.detected_at`,
        params.assessmentId,
        findingId,
        raw.severity,
        now
      );

      insertedOrUpdated += 1;
    }

    return insertedOrUpdated;
  });
}

function mapFindingRow(row: {
  id: string;
  fingerprint: string;
  workspace_id: string;
  project_id: string;
  project_name?: string;
  assessment_id: string;
  assessment_name?: string;
  scanner_id: string;
  scanner_name: string;
  source_origin: FindingDTO['sourceOrigin'];
  title: string;
  severity: SeverityLevel;
  confidence: 'High' | 'Medium' | 'Low';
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
  status: FindingStatus;
  assigned_to: string | null;
  assigned_to_name?: string | null;
  is_demo: number;
  first_detected_at: string;
  last_detected_at: string;
  created_at: string;
  updated_at: string;
}): FindingDTO {
  return {
    id: row.id,
    fingerprint: row.fingerprint,
    workspaceId: row.workspace_id,
    projectId: row.project_id,
    projectName: row.project_name,
    assessmentId: row.assessment_id,
    assessmentName: row.assessment_name,
    scannerId: row.scanner_id,
    scannerName: row.scanner_name,
    sourceOrigin: row.source_origin,
    title: row.title,
    severity: row.severity,
    confidence: row.confidence,
    category: row.category,
    affectedComponent: row.affected_component,
    lineNumber: row.line_number !== null && row.line_number !== undefined ? Number(row.line_number) : null,
    description: row.description,
    technicalEvidence: row.technical_evidence,
    remediationGuidance: row.remediation_guidance,
    cveReference: row.cve_reference,
    cweReference: row.cwe_reference,
    epssScore: row.epss_score !== null && row.epss_score !== undefined ? Number(row.epss_score) : null,
    epssPercentile: row.epss_percentile !== null && row.epss_percentile !== undefined ? Number(row.epss_percentile) : null,
    isKev: Number(row.is_kev ?? 0) === 1,
    kevDueDate: row.kev_due_date ?? null,
    kevRansomwareUse: row.kev_ransomware_use ?? null,
    status: row.status,
    assignedTo: row.assigned_to,
    assignedToName: row.assigned_to_name ?? null,
    isDemo: Number(row.is_demo) === 1,
    firstDetectedAt: row.first_detected_at,
    lastDetectedAt: row.last_detected_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function listFindings(
  workspaceId: string,
  options: {
    projectId?: string;
    assessmentId?: string;
    severity?: string;
    status?: string;
    category?: string;
    scannerId?: string;
    search?: string;
    sortBy?: 'severity' | 'lastDetectedAt' | 'firstDetectedAt' | 'title';
    sortDir?: 'asc' | 'desc';
    limit?: number;
    offset?: number;
  } = {}
): Promise<{ items: FindingDTO[]; total: number }> {
  const db = getDb();
  const conditions: string[] = ['f.workspace_id = ?'];
  const values: Array<string | number> = [workspaceId];

  if (options.projectId) {
    conditions.push('f.project_id = ?');
    values.push(options.projectId);
  }
  if (options.assessmentId) {
    conditions.push('EXISTS (SELECT 1 FROM assessment_findings af WHERE af.finding_id = f.id AND af.assessment_id = ?)');
    values.push(options.assessmentId);
  }
  if (options.severity) {
    conditions.push('f.severity = ?');
    values.push(options.severity);
  }
  if (options.status) {
    conditions.push('f.status = ?');
    values.push(options.status);
  }
  if (options.category) {
    conditions.push('f.category = ?');
    values.push(options.category);
  }
  if (options.scannerId) {
    conditions.push('f.scanner_id = ?');
    values.push(options.scannerId);
  }
  if (options.search) {
    conditions.push(
      '(LOWER(f.title) LIKE LOWER(?) OR LOWER(f.affected_component) LIKE LOWER(?) OR LOWER(COALESCE(f.cve_reference, \'\')) LIKE LOWER(?) OR LOWER(COALESCE(f.cwe_reference, \'\')) LIKE LOWER(?) OR LOWER(f.fingerprint) LIKE LOWER(?))'
    );
    const q = `%${options.search}%`;
    values.push(q, q, q, q, q);
  }

  const where = conditions.join(' AND ');
  const totalRow = await db.get<{ total: number | string }>(
    `SELECT COUNT(*) as total FROM findings f WHERE ${where}`,
    ...values
  );

  const dir = options.sortDir === 'asc' ? 'ASC' : 'DESC';
  let orderClause = `CASE f.severity WHEN 'Critical' THEN 5 WHEN 'High' THEN 4 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 2 ELSE 1 END ${dir}, f.last_detected_at DESC`;
  if (options.sortBy === 'lastDetectedAt') orderClause = `f.last_detected_at ${dir}`;
  if (options.sortBy === 'firstDetectedAt') orderClause = `f.first_detected_at ${dir}`;
  if (options.sortBy === 'title') orderClause = `f.title ${dir}`;

  const rawLimit = typeof options.limit === 'number' && Number.isFinite(options.limit) ? Math.trunc(options.limit) : 50;
  const rawOffset = typeof options.offset === 'number' && Number.isFinite(options.offset) ? Math.trunc(options.offset) : 0;
  const limit = Math.min(Math.max(rawLimit, 1), 200);
  const offset = Math.max(rawOffset, 0);

  const rows = await db.all<Parameters<typeof mapFindingRow>[0]>(
    `SELECT f.*, p.name as project_name, a.name as assessment_name, u.name as assigned_to_name
     FROM findings f
     JOIN projects p ON p.id = f.project_id
     JOIN assessments a ON a.id = f.assessment_id
     LEFT JOIN users u ON u.id = f.assigned_to
     WHERE ${where}
     ORDER BY ${orderClause}
     LIMIT ? OFFSET ?`,
    ...values,
    limit,
    offset
  );

  return {
    total: Number(totalRow?.total ?? 0),
    items: rows.map(mapFindingRow),
  };
}

export async function getFindingDetail(
  workspaceId: string,
  findingId: string
): Promise<{ finding: FindingDTO; events: FindingEventDTO[]; notes: RemediationNoteDTO[] } | null> {
  const db = getDb();
  const row = await db.get<Parameters<typeof mapFindingRow>[0]>(
    `SELECT f.*, p.name as project_name, a.name as assessment_name, u.name as assigned_to_name
     FROM findings f
     JOIN projects p ON p.id = f.project_id
     JOIN assessments a ON a.id = f.assessment_id
     LEFT JOIN users u ON u.id = f.assigned_to
     WHERE f.workspace_id = ? AND f.id = ?`,
    workspaceId,
    findingId
  );

  if (!row) return null;

  const events = await db.all<{
    id: string;
    finding_id: string;
    actor_name: string;
    event_type: string;
    old_value: string | null;
    new_value: string | null;
    created_at: string;
  }>(
    `SELECT id, finding_id, actor_name, event_type, old_value, new_value, created_at
     FROM finding_events
     WHERE workspace_id = ? AND finding_id = ?
     ORDER BY created_at DESC`,
    workspaceId,
    findingId
  );

  const notes = await db.all<{
    id: string;
    finding_id: string;
    author_id: string;
    author_name: string;
    content: string;
    created_at: string;
  }>(
    `SELECT id, finding_id, author_id, author_name, content, created_at
     FROM remediation_notes
     WHERE workspace_id = ? AND finding_id = ?
     ORDER BY created_at DESC`,
    workspaceId,
    findingId
  );

  return {
    finding: mapFindingRow(row),
    events: events.map((e) => ({
      id: e.id,
      findingId: e.finding_id,
      actorName: e.actor_name,
      eventType: e.event_type,
      oldValue: e.old_value,
      newValue: e.new_value,
      createdAt: e.created_at,
    })),
    notes: notes.map((n) => ({
      id: n.id,
      findingId: n.finding_id,
      authorId: n.author_id,
      authorName: n.author_name,
      content: n.content,
      createdAt: n.created_at,
    })),
  };
}

export async function updateFindingStatus(
  auth: AuthContext,
  findingIds: string[],
  status: FindingStatus
): Promise<number> {
  if (findingIds.length === 0) return 0;
  const now = new Date().toISOString();

  const updated = await withTransaction(async (tx) => {
    let count = 0;

    for (const id of findingIds) {
      const existing = await tx.get<{ id: string; status: string }>(
        'SELECT id, status FROM findings WHERE workspace_id = ? AND id = ?',
        auth.workspace.id,
        id
      );
      if (!existing) continue;
      if (existing.status === status) continue;
      await tx.run(
        'UPDATE findings SET status = ?, updated_at = ? WHERE workspace_id = ? AND id = ?',
        status,
        now,
        auth.workspace.id,
        id
      );
      await tx.run(
        `INSERT INTO finding_events (id, workspace_id, finding_id, actor_id, actor_name, event_type, old_value, new_value, created_at)
         VALUES (?, ?, ?, ?, ?, 'status_changed', ?, ?, ?)`,
        generateId('fev'),
        auth.workspace.id,
        id,
        auth.user.id,
        auth.user.name,
        existing.status,
        status,
        now
      );
      count += 1;
    }
    return count;
  });

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'finding.status_update',
    resourceType: 'finding',
    resourceId: findingIds.length === 1 ? findingIds[0] : `${findingIds.length}_items`,
    result: 'success',
    metadata: { status, updatedCount: updated },
  });

  return updated;
}

export async function addRemediationNote(
  auth: AuthContext,
  findingId: string,
  content: string
): Promise<RemediationNoteDTO> {
  const db = getDb();
  const exists = await db.get<{ id: string }>(
    'SELECT id FROM findings WHERE workspace_id = ? AND id = ?',
    auth.workspace.id,
    findingId
  );
  if (!exists) {
    throw new Error('Finding not found in workspace.');
  }

  const now = new Date().toISOString();
  const noteId = generateId('note');

  await withTransaction(async (tx) => {
    await tx.run(
      `INSERT INTO remediation_notes (id, workspace_id, finding_id, author_id, author_name, content, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      noteId,
      auth.workspace.id,
      findingId,
      auth.user.id,
      auth.user.name,
      content.trim(),
      now
    );

    await tx.run(
      `INSERT INTO finding_events (id, workspace_id, finding_id, actor_id, actor_name, event_type, old_value, new_value, created_at)
       VALUES (?, ?, ?, ?, ?, 'note_added', NULL, ?, ?)`,
      generateId('fev'),
      auth.workspace.id,
      findingId,
      auth.user.id,
      auth.user.name,
      content.trim().slice(0, 120),
      now
    );
  });

  return {
    id: noteId,
    findingId,
    authorId: auth.user.id,
    authorName: auth.user.name,
    content: content.trim(),
    createdAt: now,
  };
}
