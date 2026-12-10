import PDFDocument from 'pdfkit';
import { getDb } from '../db/database.ts';
import { generateId, redactSensitiveText } from '../security/crypto.ts';
import { logActivity } from './activityService.ts';
import type { AuthContext } from './authService.ts';
import { getProjectById } from './projectService.ts';
import type { FindingDTO, ReportDTO, ReportScopeType } from '../../shared/types.ts';

interface ReportPayload {
  title: string;
  generatedAt: string;
  generatedBy: string;
  workspaceName: string;
  scopeType: ReportScopeType;
  projectDetails: {
    id: string;
    name: string;
    projectType: string;
    description: string;
    repositoryUrl: string | null;
    targetUrl: string | null;
    scopeNotes: string;
  } | null;
  assessmentDates: { earliest: string | null; latest: string | null };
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
    fingerprint: string;
    title: string;
    severity: string;
    confidence: string;
    status: string;
    category: string;
    scannerName: string;
    affectedComponent: string;
    lineNumber: number | null;
    cveReference: string | null;
    cweReference: string | null;
    epssScore: number | null;
    epssPercentile: number | null;
    isKev: boolean;
    kevDueDate: string | null;
    description: string;
    technicalEvidence: string;
    remediationGuidance: string;
  }>;
  limitations: string[];
  conclusion: string;
  isDemo: boolean;
}

function csvSafeCell(value: string | number | boolean | null | undefined): string {
  const str = String(value ?? '');
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export async function generateReport(
  auth: AuthContext,
  input: {
    title: string;
    scopeType: ReportScopeType;
    projectId?: string | null;
    assessmentIds?: string[];
    findingIds?: string[];
  }
): Promise<ReportDTO> {
  const db = getDb();
  let projectDetails: ReportPayload['projectDetails'] = null;

  if (input.projectId) {
    const project = await getProjectById(auth.workspace.id, input.projectId);
    if (!project) throw new Error('Selected project not found in workspace.');
    projectDetails = {
      id: project.id,
      name: project.name,
      projectType: project.projectType,
      description: project.description,
      repositoryUrl: project.repositoryUrl,
      targetUrl: project.targetUrl,
      scopeNotes: project.scopeNotes,
    };
  }

  let findingsRows: Array<FindingDTO & { isDemoFlag: number }> = [];

  if (input.scopeType === 'selected_findings') {
    if (!input.findingIds?.length) {
      throw new Error('Selected findings scope requires at least one findingId.');
    }
    const placeholders = input.findingIds.map(() => '?').join(',');
    const rows = await db.all<Record<string, unknown>>(
      `SELECT * FROM findings WHERE workspace_id = ? AND id IN (${placeholders})`,
      auth.workspace.id,
      ...input.findingIds
    );
    findingsRows = rows.map(mapRawFindingRow);
  } else if (input.scopeType === 'assessment' || input.scopeType === 'multi_assessment') {
    if (!input.assessmentIds?.length) {
      throw new Error('Assessment report scope requires at least one assessmentId.');
    }
    const placeholders = input.assessmentIds.map(() => '?').join(',');
    const rows = await db.all<Record<string, unknown>>(
      `SELECT DISTINCT f.* FROM findings f
       JOIN assessment_findings af ON af.finding_id = f.id
       WHERE f.workspace_id = ? AND af.assessment_id IN (${placeholders})`,
      auth.workspace.id,
      ...input.assessmentIds
    );
    findingsRows = rows.map(mapRawFindingRow);
  } else if (input.scopeType === 'project') {
    if (!input.projectId) {
      throw new Error('Project report scope requires a projectId.');
    }
    const rows = await db.all<Record<string, unknown>>(
      'SELECT * FROM findings WHERE workspace_id = ? AND project_id = ?',
      auth.workspace.id,
      input.projectId
    );
    findingsRows = rows.map(mapRawFindingRow);
  } else {
    const rows = await db.all<Record<string, unknown>>(
      'SELECT * FROM findings WHERE workspace_id = ?',
      auth.workspace.id
    );
    findingsRows = rows.map(mapRawFindingRow);
  }

  const summary = {
    totalFindings: findingsRows.length,
    critical: findingsRows.filter((f) => f.severity === 'Critical').length,
    high: findingsRows.filter((f) => f.severity === 'High').length,
    medium: findingsRows.filter((f) => f.severity === 'Medium').length,
    low: findingsRows.filter((f) => f.severity === 'Low').length,
    informational: findingsRows.filter((f) => f.severity === 'Informational').length,
  };

  const scannersUsed = Array.from(new Set(findingsRows.map((f) => f.scannerName)));
  const dates = findingsRows.map((f) => f.lastDetectedAt).sort();
  const isDemo = findingsRows.some((f) => f.isDemoFlag === 1);

  const executiveSummary =
    summary.totalFindings === 0
      ? 'No security findings were recorded within the selected assessment scope.'
      : `This security report covers ${summary.totalFindings} normalized finding(s) across ${
          scannersUsed.length || 1
        } external API provider/intelligence source(s): ${summary.critical} Critical, ${summary.high} High, ${summary.medium} Medium, ${
          summary.low
        } Low, and ${summary.informational} Informational.`;

  const limitations = [
    'STP orchestrates external security APIs and vulnerability intelligence feeds (OSV.dev, FIRST EPSS, CISA KEV); coverage depends on connected provider scopes and automated rules.',
    'All sensitive credential fragments detected in technical evidence are automatically redacted in this report.',
  ];
  if (isDemo) {
    limitations.unshift('NOTICE: This report includes clearly labeled Demo Mode records created for interface evaluation.');
  }

  const conclusion =
    summary.critical > 0 || summary.high > 0
      ? 'Immediate remediation is recommended for all Critical, High, and CISA KEV actively exploited findings prior to production release.'
      : 'Continue routine API-orchestrated assessments and monitor OSV.dev, EPSS, and CISA KEV advisories as code changes are introduced.';

  const payload: ReportPayload = {
    title: input.title.trim(),
    generatedAt: new Date().toISOString(),
    generatedBy: auth.user.name,
    workspaceName: auth.workspace.name,
    scopeType: input.scopeType,
    projectDetails,
    assessmentDates: {
      earliest: dates[0] ?? null,
      latest: dates[dates.length - 1] ?? null,
    },
    scannersUsed,
    executiveSummary,
    summary,
    findings: findingsRows.map((f) => ({
      id: f.id,
      fingerprint: f.fingerprint,
      title: f.title,
      severity: f.severity,
      confidence: f.confidence,
      status: f.status,
      category: f.category,
      scannerName: f.scannerName,
      affectedComponent: f.affectedComponent,
      lineNumber: f.lineNumber,
      cveReference: f.cveReference,
      cweReference: f.cweReference,
      epssScore: f.epssScore ?? null,
      epssPercentile: f.epssPercentile ?? null,
      isKev: Boolean(f.isKev),
      kevDueDate: f.kevDueDate ?? null,
      description: redactSensitiveText(f.description),
      technicalEvidence: redactSensitiveText(f.technicalEvidence),
      remediationGuidance: redactSensitiveText(f.remediationGuidance),
    })),
    limitations,
    conclusion,
    isDemo,
  };

  const reportId = generateId('rpt');
  const now = payload.generatedAt;
  await db.run(
    `INSERT INTO reports (
      id, workspace_id, project_id, title, scope_type, assessment_ids_json,
      finding_ids_json, report_payload_json, is_demo, created_by, created_by_name, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    reportId,
    auth.workspace.id,
    input.projectId ?? null,
    payload.title,
    input.scopeType,
    JSON.stringify(input.assessmentIds ?? []),
    JSON.stringify(input.findingIds ?? []),
    JSON.stringify(payload),
    isDemo ? 1 : 0,
    auth.user.id,
    auth.user.name,
    now
  );

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'report.generate',
    resourceType: 'report',
    resourceId: reportId,
    result: 'success',
    metadata: { title: payload.title, scopeType: input.scopeType, totalFindings: summary.totalFindings },
  });

  return {
    id: reportId,
    workspaceId: auth.workspace.id,
    projectId: input.projectId ?? null,
    projectName: projectDetails?.name ?? null,
    title: payload.title,
    scopeType: input.scopeType,
    assessmentIds: input.assessmentIds ?? [],
    findingIds: input.findingIds ?? [],
    summary,
    isDemo,
    createdByName: auth.user.name,
    createdAt: now,
  };
}

function mapRawFindingRow(r: Record<string, unknown>): FindingDTO & { isDemoFlag: number } {
  return {
    id: String(r.id),
    fingerprint: String(r.fingerprint),
    workspaceId: String(r.workspace_id),
    projectId: String(r.project_id),
    assessmentId: String(r.assessment_id),
    scannerId: String(r.scanner_id),
    scannerName: String(r.scanner_name),
    sourceOrigin: r.source_origin as FindingDTO['sourceOrigin'],
    title: String(r.title),
    severity: r.severity as FindingDTO['severity'],
    confidence: r.confidence as FindingDTO['confidence'],
    category: String(r.category),
    affectedComponent: String(r.affected_component),
    lineNumber: r.line_number === null || r.line_number === undefined ? null : Number(r.line_number),
    description: String(r.description),
    technicalEvidence: String(r.technical_evidence),
    remediationGuidance: String(r.remediation_guidance),
    cveReference: r.cve_reference ? String(r.cve_reference) : null,
    cweReference: r.cwe_reference ? String(r.cwe_reference) : null,
    epssScore: r.epss_score === null || r.epss_score === undefined ? null : Number(r.epss_score),
    epssPercentile: r.epss_percentile === null || r.epss_percentile === undefined ? null : Number(r.epss_percentile),
    isKev: Number(r.is_kev ?? 0) === 1,
    kevDueDate: r.kev_due_date ? String(r.kev_due_date) : null,
    kevRansomwareUse: r.kev_ransomware_use ? String(r.kev_ransomware_use) : null,
    status: r.status as FindingDTO['status'],
    assignedTo: r.assigned_to ? String(r.assigned_to) : null,
    isDemo: Number(r.is_demo) === 1,
    isDemoFlag: Number(r.is_demo),
    firstDetectedAt: String(r.first_detected_at),
    lastDetectedAt: String(r.last_detected_at),
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}

export async function listReports(workspaceId: string): Promise<ReportDTO[]> {
  const db = getDb();
  const rows = await db.all<{
    id: string;
    workspace_id: string;
    project_id: string | null;
    project_name: string | null;
    title: string;
    scope_type: ReportScopeType;
    assessment_ids_json: string;
    finding_ids_json: string;
    report_payload_json: string;
    is_demo: number;
    created_by_name: string;
    created_at: string;
  }>(
    `SELECT r.*, p.name as project_name
     FROM reports r
     LEFT JOIN projects p ON p.id = r.project_id
     WHERE r.workspace_id = ?
     ORDER BY r.created_at DESC`,
    workspaceId
  );

  return rows.map((r) => {
    const payload = JSON.parse(r.report_payload_json) as ReportPayload;
    return {
      id: r.id,
      workspaceId: r.workspace_id,
      projectId: r.project_id,
      projectName: r.project_name,
      title: r.title,
      scopeType: r.scope_type,
      assessmentIds: JSON.parse(r.assessment_ids_json || '[]'),
      findingIds: JSON.parse(r.finding_ids_json || '[]'),
      summary: payload.summary,
      isDemo: Number(r.is_demo) === 1,
      createdByName: r.created_by_name,
      createdAt: r.created_at,
    };
  });
}

export async function getReportPayload(workspaceId: string, reportId: string): Promise<ReportPayload | null> {
  const db = getDb();
  const row = await db.get<{ report_payload_json: string }>(
    'SELECT report_payload_json FROM reports WHERE workspace_id = ? AND id = ?',
    workspaceId,
    reportId
  );
  if (!row) return null;
  return JSON.parse(row.report_payload_json) as ReportPayload;
}

export function renderReportMarkdown(payload: ReportPayload): string {
  const lines: string[] = [
    `# ${payload.title}`,
    '',
    `- **Workspace:** ${payload.workspaceName}`,
    `- **Generated At:** ${payload.generatedAt}`,
    `- **Generated By:** ${payload.generatedBy}`,
    `- **Scope Type:** ${payload.scopeType}`,
    `- **Providers Used:** ${payload.scannersUsed.join(', ') || 'None'}`,
    '',
  ];

  if (payload.projectDetails) {
    lines.push(
      '## Project Details',
      `- **Name:** ${payload.projectDetails.name}`,
      `- **Type:** ${payload.projectDetails.projectType}`,
      `- **Description:** ${payload.projectDetails.description || 'N/A'}`,
      `- **Scope Notes:** ${payload.projectDetails.scopeNotes || 'N/A'}`,
      ''
    );
  }

  lines.push(
    '## Executive Summary',
    payload.executiveSummary,
    '',
    '### Severity Breakdown',
    `| Severity | Count |`,
    `| --- | ---: |`,
    `| Critical | ${payload.summary.critical} |`,
    `| High | ${payload.summary.high} |`,
    `| Medium | ${payload.summary.medium} |`,
    `| Low | ${payload.summary.low} |`,
    `| Informational | ${payload.summary.informational} |`,
    `| **Total** | **${payload.summary.totalFindings}** |`,
    '',
    '## Vulnerability Details',
    ''
  );

  for (const f of payload.findings) {
    const intel = [
      f.epssScore !== null ? `EPSS ${(f.epssScore * 100).toFixed(2)}%` : null,
      f.isKev ? `CISA KEV (Due ${f.kevDueDate || 'Listed'})` : null,
    ]
      .filter(Boolean)
      .join(' · ');

    lines.push(
      `### [${f.severity}] ${f.title}`,
      `- **Status:** ${f.status} | **Category:** ${f.category} | **Source:** ${f.scannerName}`,
      `- **Affected Component:** \`${f.affectedComponent}${f.lineNumber ? `:${f.lineNumber}` : ''}\``,
      `- **References:** ${[f.cveReference, f.cweReference].filter(Boolean).join(', ') || 'N/A'}${intel ? ` | **Intelligence:** ${intel}` : ''}`,
      `- **Description:** ${f.description}`,
      `- **Technical Evidence:** \`${f.technicalEvidence}\``,
      `- **Remediation:** ${f.remediationGuidance}`,
      ''
    );
  }

  lines.push('## Assessment Limitations', ...payload.limitations.map((l) => `- ${l}`), '', '## Conclusion', payload.conclusion);
  return lines.join('\n');
}

export function renderReportCsv(payload: ReportPayload): string {
  const header = [
    'ID',
    'Fingerprint',
    'Title',
    'Severity',
    'Confidence',
    'Status',
    'Category',
    'Source Provider',
    'Affected Component',
    'Line',
    'CVE',
    'CWE',
    'EPSS Score',
    'CISA KEV',
    'KEV Due Date',
    'Description',
    'Evidence',
    'Remediation',
  ].join(',');

  const rows = payload.findings.map((f) =>
    [
      csvSafeCell(f.id),
      csvSafeCell(f.fingerprint),
      csvSafeCell(f.title),
      csvSafeCell(f.severity),
      csvSafeCell(f.confidence),
      csvSafeCell(f.status),
      csvSafeCell(f.category),
      csvSafeCell(f.scannerName),
      csvSafeCell(f.affectedComponent),
      csvSafeCell(f.lineNumber),
      csvSafeCell(f.cveReference),
      csvSafeCell(f.cweReference),
      csvSafeCell(f.epssScore),
      csvSafeCell(f.isKev),
      csvSafeCell(f.kevDueDate),
      csvSafeCell(f.description),
      csvSafeCell(f.technicalEvidence),
      csvSafeCell(f.remediationGuidance),
    ].join(',')
  );

  return [header, ...rows].join('\n');
}

export function renderReportPdfBuffer(payload: ReportPayload): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 48, size: 'A4', bufferPages: true });
    const chunks: Buffer[] = [];
    doc.on('data', (c: Buffer) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    doc.fontSize(20).fillColor('#0F172A').text(payload.title);
    doc.moveDown(0.3);
    doc.fontSize(10).fillColor('#475569').text(
      `STP Security Testing Platform  |  Workspace: ${payload.workspaceName}  |  Generated: ${payload.generatedAt.slice(0, 19)}Z`
    );
    doc.moveDown(0.8);
    doc.moveTo(48, doc.y).lineTo(547, doc.y).strokeColor('#CBD5E1').stroke();
    doc.moveDown(0.8);

    if (payload.projectDetails) {
      doc.fontSize(13).fillColor('#0F172A').text('Project Overview');
      doc.moveDown(0.3);
      doc.fontSize(10).fillColor('#334155');
      doc.text(`Project: ${payload.projectDetails.name} (${payload.projectDetails.projectType})`);
      if (payload.projectDetails.description) doc.text(`Description: ${payload.projectDetails.description}`);
      if (payload.projectDetails.scopeNotes) doc.text(`Scope: ${payload.projectDetails.scopeNotes}`);
      doc.moveDown(0.8);
    }

    doc.fontSize(13).fillColor('#0F172A').text('Executive Summary');
    doc.moveDown(0.3);
    doc.fontSize(10).fillColor('#334155').text(payload.executiveSummary);
    doc.moveDown(0.5);
    doc.text(`Providers Used: ${payload.scannersUsed.join(', ') || 'N/A'}`);
    doc.text(
      `Severity Totals — Critical: ${payload.summary.critical}  |  High: ${payload.summary.high}  |  Medium: ${payload.summary.medium}  |  Low: ${payload.summary.low}  |  Info: ${payload.summary.informational}`
    );
    doc.moveDown(1);

    doc.fontSize(13).fillColor('#0F172A').text('Vulnerability Findings');
    doc.moveDown(0.4);

    if (payload.findings.length === 0) {
      doc.fontSize(10).fillColor('#475569').text('No vulnerabilities recorded for this report scope.');
    } else {
      for (const [idx, f] of payload.findings.entries()) {
        if (doc.y > 700) doc.addPage();
        doc.fontSize(11).fillColor('#0F172A').text(`${idx + 1}. [${f.severity}] ${f.title}`);
        const intelText = [
          f.epssScore !== null ? `EPSS: ${(f.epssScore * 100).toFixed(2)}%` : null,
          f.isKev ? `CISA KEV (Due ${f.kevDueDate || 'Listed'})` : null,
        ]
          .filter(Boolean)
          .join(' | ');
        doc.fontSize(9).fillColor('#475569').text(
          `Status: ${f.status}  |  Category: ${f.category}  |  Source: ${f.scannerName}  |  Refs: ${
            [f.cveReference, f.cweReference].filter(Boolean).join(', ') || 'None'
          }${intelText ? `  |  ${intelText}` : ''}`
        );
        doc.fontSize(9).fillColor('#334155').text(
          `Component: ${f.affectedComponent}${f.lineNumber ? `:${f.lineNumber}` : ''}`
        );
        doc.fontSize(9.5).fillColor('#1E293B').text(`Description: ${f.description}`);
        doc.fontSize(9).fillColor('#475569').text(`Evidence: ${f.technicalEvidence}`);
        doc.fontSize(9.5).fillColor('#0F766E').text(`Remediation: ${f.remediationGuidance}`);
        doc.moveDown(0.7);
      }
    }

    if (doc.y > 680) doc.addPage();
    doc.fontSize(13).fillColor('#0F172A').text('Assessment Limitations & Conclusion');
    doc.moveDown(0.3);
    doc.fontSize(9.5).fillColor('#334155');
    for (const lim of payload.limitations) {
      doc.text(`• ${lim}`);
    }
    doc.moveDown(0.4);
    doc.fontSize(10).fillColor('#0F172A').text(payload.conclusion);

    doc.end();
  });
}
