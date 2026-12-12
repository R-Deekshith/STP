import fs from 'node:fs';
import path from 'node:path';
import { getDb } from '../db/database.ts';
import { generateId } from '../security/crypto.ts';
import { assertSafeProjectUrl } from '../security/ssrf.ts';
import { logActivity } from './activityService.ts';
import type { AuthContext } from './authService.ts';
import { deleteProjectFolderFromSupabaseStorage } from './supabaseStorageService.ts';
import { getStorageRoot } from './uploadService.ts';
import type { ProjectDTO, ProjectType } from '../../shared/types.ts';

function mapProjectRow(row: {
  id: string;
  workspace_id: string;
  owner_id: string;
  owner_name: string;
  name: string;
  description: string;
  project_type: string;
  repository_url: string | null;
  repository_branch: string | null;
  target_url: string | null;
  scope_notes: string;
  allowed_targets_json: string;
  status: 'active' | 'archived';
  is_demo: number;
  last_assessment_at: string | null;
  created_at: string;
  updated_at: string;
  scan_count?: number | string;
  open_finding_count?: number | string;
  critical_count?: number | string;
  high_count?: number | string;
}): ProjectDTO {
  return {
    id: row.id,
    workspaceId: row.workspace_id,
    ownerId: row.owner_id,
    ownerName: row.owner_name,
    name: row.name,
    description: row.description,
    projectType: row.project_type as ProjectType,
    repositoryUrl: row.repository_url,
    repositoryBranch: row.repository_branch,
    targetUrl: row.target_url,
    scopeNotes: row.scope_notes,
    allowedTargets: JSON.parse(row.allowed_targets_json || '[]'),
    status: row.status,
    isDemo: Number(row.is_demo) === 1,
    lastAssessmentAt: row.last_assessment_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    scanCount: Number(row.scan_count ?? 0),
    openFindingCount: Number(row.open_finding_count ?? 0),
    criticalCount: Number(row.critical_count ?? 0),
    highCount: Number(row.high_count ?? 0),
  };
}

export async function listProjects(workspaceId: string): Promise<ProjectDTO[]> {
  const db = getDb();
  const rows = await db.all<Parameters<typeof mapProjectRow>[0]>(
    `SELECT p.*, u.name as owner_name,
      (SELECT COUNT(*) FROM assessments a WHERE a.project_id = p.id AND a.deleted_at IS NULL) as scan_count,
      (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.status IN ('Open', 'In Review', 'Confirmed')) as open_finding_count,
      (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.severity = 'Critical' AND f.status != 'Resolved' AND f.status != 'False Positive') as critical_count,
      (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.severity = 'High' AND f.status != 'Resolved' AND f.status != 'False Positive') as high_count
     FROM projects p
     JOIN users u ON u.id = p.owner_id
     WHERE p.workspace_id = ?
     ORDER BY p.updated_at DESC`,
    workspaceId
  );

  return rows.map(mapProjectRow);
}

export async function getProjectById(workspaceId: string, projectId: string): Promise<ProjectDTO | null> {
  const db = getDb();
  const row = await db.get<Parameters<typeof mapProjectRow>[0]>(
    `SELECT p.*, u.name as owner_name,
      (SELECT COUNT(*) FROM assessments a WHERE a.project_id = p.id AND a.deleted_at IS NULL) as scan_count,
      (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.status IN ('Open', 'In Review', 'Confirmed')) as open_finding_count,
      (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.severity = 'Critical' AND f.status != 'Resolved' AND f.status != 'False Positive') as critical_count,
      (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.severity = 'High' AND f.status != 'Resolved' AND f.status != 'False Positive') as high_count
     FROM projects p
     JOIN users u ON u.id = p.owner_id
     WHERE p.workspace_id = ? AND p.id = ?`,
    workspaceId,
    projectId
  );

  return row ? mapProjectRow(row) : null;
}

export async function createProject(
  auth: AuthContext,
  input: {
    name: string;
    description?: string;
    projectType: ProjectType;
    repositoryUrl?: string | null;
    repositoryBranch?: string | null;
    targetUrl?: string | null;
    scopeNotes?: string;
    allowedTargets?: string[];
  }
): Promise<ProjectDTO> {
  const db = getDb();
  const id = generateId('prj');
  const now = new Date().toISOString();
  const allowedTargets = (input.allowedTargets ?? []).map((t) => t.trim()).filter(Boolean);
  const repositoryUrl = input.repositoryUrl?.trim()
    ? assertSafeProjectUrl(input.repositoryUrl, 'Repository URL')
    : null;
  const targetUrl = input.targetUrl?.trim()
    ? assertSafeProjectUrl(input.targetUrl, 'Target URL')
    : null;

  await db.run(
    `INSERT INTO projects (
      id, workspace_id, owner_id, name, description, project_type,
      repository_url, repository_branch, target_url, scope_notes, allowed_targets_json,
      status, is_demo, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 0, ?, ?)`,
    id,
    auth.workspace.id,
    auth.user.id,
    input.name.trim(),
    (input.description ?? '').trim(),
    input.projectType,
    repositoryUrl,
    input.repositoryBranch?.trim() || null,
    targetUrl,
    (input.scopeNotes ?? '').trim(),
    JSON.stringify(allowedTargets),
    now,
    now
  );

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'project.create',
    resourceType: 'project',
    resourceId: id,
    result: 'success',
    metadata: { name: input.name.trim(), projectType: input.projectType },
  });

  const created = await getProjectById(auth.workspace.id, id);
  if (!created) throw new Error('Failed to retrieve created project.');
  return created;
}

export async function updateProject(
  auth: AuthContext,
  projectId: string,
  input: Partial<{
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
): Promise<ProjectDTO> {
  const existing = await getProjectById(auth.workspace.id, projectId);
  if (!existing) {
    throw new Error('Project not found in workspace.');
  }

  const db = getDb();
  const now = new Date().toISOString();
  const allowedTargets = input.allowedTargets !== undefined
    ? input.allowedTargets.map((t) => t.trim()).filter(Boolean)
    : existing.allowedTargets;

  const nextRepositoryUrl =
    input.repositoryUrl !== undefined
      ? input.repositoryUrl?.trim()
        ? assertSafeProjectUrl(input.repositoryUrl, 'Repository URL')
        : null
      : existing.repositoryUrl;
  const nextTargetUrl =
    input.targetUrl !== undefined
      ? input.targetUrl?.trim()
        ? assertSafeProjectUrl(input.targetUrl, 'Target URL')
        : null
      : existing.targetUrl;

  await db.run(
    `UPDATE projects SET
      name = ?, description = ?, project_type = ?, repository_url = ?, repository_branch = ?,
      target_url = ?, scope_notes = ?, allowed_targets_json = ?, status = ?, updated_at = ?
     WHERE id = ? AND workspace_id = ?`,
    input.name !== undefined ? input.name.trim() : existing.name,
    input.description !== undefined ? input.description.trim() : existing.description,
    input.projectType ?? existing.projectType,
    nextRepositoryUrl,
    input.repositoryBranch !== undefined ? input.repositoryBranch?.trim() || null : existing.repositoryBranch,
    nextTargetUrl,
    input.scopeNotes !== undefined ? input.scopeNotes.trim() : existing.scopeNotes,
    JSON.stringify(allowedTargets),
    input.status ?? existing.status,
    now,
    projectId,
    auth.workspace.id
  );

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'project.update',
    resourceType: 'project',
    resourceId: projectId,
    result: 'success',
  });

  const updated = await getProjectById(auth.workspace.id, projectId);
  if (!updated) throw new Error('Failed to load updated project.');
  return updated;
}

export async function deleteProject(auth: AuthContext, projectId: string): Promise<void> {
  const existing = await getProjectById(auth.workspace.id, projectId);
  if (!existing) {
    throw new Error('Project not found in workspace.');
  }

  const db = getDb();
  await db.run('DELETE FROM projects WHERE id = ? AND workspace_id = ?', projectId, auth.workspace.id);

  const projectStorageDir = path.join(getStorageRoot(), auth.workspace.id, projectId);
  if (fs.existsSync(projectStorageDir)) {
    fs.rmSync(projectStorageDir, { recursive: true, force: true });
  }
  await deleteProjectFolderFromSupabaseStorage(auth.workspace.id, projectId);

  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'project.delete',
    resourceType: 'project',
    resourceId: projectId,
    result: 'success',
    metadata: { name: existing.name },
  });
}
