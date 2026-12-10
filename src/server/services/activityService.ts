import { getDb } from '../db/database.ts';
import { generateId, redactSensitiveText } from '../security/crypto.ts';
import type { ActivityLogDTO } from '../../shared/types.ts';

const BLOCKED_META_KEYS = new Set([
  'password',
  'passwordHash',
  'token',
  'apiKey',
  'secret',
  'authorization',
  'encryptedToken',
  'applicationToken',
  'credentials',
  'sourceCode',
]);

function sanitizeMetadata(meta: Record<string, unknown>): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(meta)) {
    if (BLOCKED_META_KEYS.has(k)) continue;
    if (typeof v === 'string') {
      clean[k] = redactSensitiveText(v).slice(0, 500);
    } else if (typeof v === 'number' || typeof v === 'boolean' || v === null) {
      clean[k] = v;
    } else if (Array.isArray(v)) {
      clean[k] = v.slice(0, 20).map((item) => (typeof item === 'string' ? redactSensitiveText(item).slice(0, 120) : item));
    }
  }
  return clean;
}

export async function logActivity(params: {
  workspaceId: string;
  userId: string | null;
  userName: string;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  result: 'success' | 'failure' | 'denied';
  metadata?: Record<string, unknown>;
}): Promise<void> {
  try {
    const db = getDb();
    const safeMeta = sanitizeMetadata(params.metadata ?? {});
    await db.run(
      `INSERT INTO activity_logs (id, workspace_id, user_id, user_name, action, resource_type, resource_id, result, metadata_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      generateId('act'),
      params.workspaceId,
      params.userId,
      params.userName,
      params.action,
      params.resourceType,
      params.resourceId ?? null,
      params.result,
      JSON.stringify(safeMeta),
      new Date().toISOString()
    );
  } catch (err) {
    console.error('Failed to write activity log:', err);
  }
}

export async function listActivityLogs(
  workspaceId: string,
  options: { limit?: number; offset?: number; action?: string; result?: string; search?: string } = {}
): Promise<{ items: ActivityLogDTO[]; total: number }> {
  const db = getDb();
  const rawLimit = typeof options.limit === 'number' && Number.isFinite(options.limit) ? Math.trunc(options.limit) : 50;
  const rawOffset = typeof options.offset === 'number' && Number.isFinite(options.offset) ? Math.trunc(options.offset) : 0;
  const limit = Math.min(Math.max(rawLimit, 1), 200);
  const offset = Math.max(rawOffset, 0);

  const conditions: string[] = ['workspace_id = ?'];
  const values: Array<string | number> = [workspaceId];

  if (options.action) {
    conditions.push('action = ?');
    values.push(options.action);
  }
  if (options.result) {
    conditions.push('result = ?');
    values.push(options.result);
  }
  if (options.search) {
    conditions.push(
      '(LOWER(action) LIKE LOWER(?) OR LOWER(resource_type) LIKE LOWER(?) OR LOWER(user_name) LIKE LOWER(?) OR LOWER(metadata_json) LIKE LOWER(?))'
    );
    const q = `%${options.search}%`;
    values.push(q, q, q, q);
  }

  const where = conditions.join(' AND ');
  const countRow = await db.get<{ total: number | string }>(
    `SELECT COUNT(*) as total FROM activity_logs WHERE ${where}`,
    ...values
  );
  const rows = await db.all<{
    id: string;
    workspace_id: string;
    user_id: string | null;
    user_name: string;
    action: string;
    resource_type: string;
    resource_id: string | null;
    result: 'success' | 'failure' | 'denied';
    metadata_json: string;
    created_at: string;
  }>(
    `SELECT id, workspace_id, user_id, user_name, action, resource_type, resource_id, result, metadata_json, created_at
     FROM activity_logs
     WHERE ${where}
     ORDER BY created_at DESC
     LIMIT ? OFFSET ?`,
    ...values,
    limit,
    offset
  );

  return {
    total: Number(countRow?.total ?? 0),
    items: rows.map((r) => ({
      id: r.id,
      workspaceId: r.workspace_id,
      userId: r.user_id,
      userName: r.user_name,
      action: r.action,
      resourceType: r.resource_type,
      resourceId: r.resource_id,
      result: r.result,
      metadata: JSON.parse(r.metadata_json || '{}'),
      createdAt: r.created_at,
    })),
  };
}
