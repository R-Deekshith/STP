import { Request, Response, NextFunction } from 'express';
import { getDb, withTransaction } from '../db/database.ts';
import { generateId, generateSessionToken, hashPassword, hashToken, verifyPassword } from '../security/crypto.ts';
import { logActivity } from './activityService.ts';
import type { UserDTO, WorkspaceDTO } from '../../shared/types.ts';

export type WorkspaceRole = 'owner' | 'admin' | 'analyst' | 'viewer';

export interface AuthContext {
  sessionId: string;
  user: UserDTO;
  workspace: WorkspaceDTO;
}

export interface AuthenticatedRequest extends Request {
  auth?: AuthContext;
}

function slugify(input: string): string {
  const base = input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 32);
  return `${base || 'workspace'}-${generateId().slice(0, 6)}`;
}

export async function registerUser(params: {
  email: string;
  name: string;
  password: string;
  workspaceName?: string;
}): Promise<{ token: string; user: UserDTO; workspace: WorkspaceDTO }> {
  const db = getDb();
  const normalizedEmail = params.email.trim().toLowerCase();
  const existing = await db.get<{ id: string }>('SELECT id FROM users WHERE email = ?', normalizedEmail);
  if (existing) {
    throw new Error('An account with this email already exists.');
  }

  const passwordHash = await hashPassword(params.password);
  const now = new Date().toISOString();
  const userId = generateId('usr');
  const workspaceId = generateId('ws');
  const wsName = (params.workspaceName?.trim() || `${params.name.trim()} Security Workspace`).slice(0, 80);
  const slug = slugify(wsName);
  const token = generateSessionToken();
  const sessionId = generateId('ses');
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();

  await withTransaction(async (tx) => {
    await tx.run(
      `INSERT INTO users (id, email, name, password_hash, is_guest, created_at, updated_at)
       VALUES (?, ?, ?, ?, 0, ?, ?)`,
      userId,
      normalizedEmail,
      params.name.trim(),
      passwordHash,
      now,
      now
    );

    await tx.run(
      `INSERT INTO workspaces (id, name, slug, is_guest, retention_days, created_by, created_at, updated_at)
       VALUES (?, ?, ?, 0, 90, ?, ?, ?)`,
      workspaceId,
      wsName,
      slug,
      userId,
      now,
      now
    );

    await tx.run(
      `INSERT INTO workspace_members (id, workspace_id, user_id, role, created_at)
       VALUES (?, ?, ?, 'owner', ?)`,
      generateId('wm'),
      workspaceId,
      userId,
      now
    );

    await tx.run(
      `INSERT INTO sessions (id, user_id, workspace_id, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      sessionId,
      userId,
      workspaceId,
      hashToken(token),
      expiresAt,
      now
    );
  });

  void logActivity({
    workspaceId,
    userId,
    userName: params.name.trim(),
    action: 'user.register',
    resourceType: 'user',
    resourceId: userId,
    result: 'success',
    metadata: { workspaceName: wsName },
  });

  return {
    token,
    user: { id: userId, email: normalizedEmail, name: params.name.trim(), isGuest: false, createdAt: now },
    workspace: { id: workspaceId, name: wsName, slug, isGuest: false, retentionDays: 90, role: 'owner', createdAt: now },
  };
}

export async function loginUser(params: {
  email: string;
  password: string;
}): Promise<{ token: string; user: UserDTO; workspace: WorkspaceDTO }> {
  const db = getDb();
  const normalizedEmail = params.email.trim().toLowerCase();
  const userRow = await db.get<{
    id: string;
    email: string;
    name: string;
    password_hash: string | null;
    is_guest: number;
    created_at: string;
  }>('SELECT id, email, name, password_hash, is_guest, created_at FROM users WHERE email = ?', normalizedEmail);

  if (!userRow || !userRow.password_hash || Number(userRow.is_guest) === 1) {
    throw new Error('Invalid email or password.');
  }

  const valid = await verifyPassword(params.password, userRow.password_hash);
  if (!valid) {
    throw new Error('Invalid email or password.');
  }

  const wsRow = await db.get<{
    id: string;
    name: string;
    slug: string;
    is_guest: number;
    retention_days: number;
    created_at: string;
    role: 'owner' | 'admin' | 'analyst' | 'viewer';
  }>(
    `SELECT w.id, w.name, w.slug, w.is_guest, w.retention_days, w.created_at, wm.role
     FROM workspace_members wm
     JOIN workspaces w ON w.id = wm.workspace_id
     WHERE wm.user_id = ?
     ORDER BY wm.created_at ASC
     LIMIT 1`,
    userRow.id
  );

  if (!wsRow) {
    throw new Error('No workspace assigned to this account.');
  }

  const token = generateSessionToken();
  const sessionId = generateId('ses');
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();

  await db.run(
    `INSERT INTO sessions (id, user_id, workspace_id, token_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    sessionId,
    userRow.id,
    wsRow.id,
    hashToken(token),
    expiresAt,
    now
  );

  void logActivity({
    workspaceId: wsRow.id,
    userId: userRow.id,
    userName: userRow.name,
    action: 'user.login',
    resourceType: 'session',
    resourceId: sessionId,
    result: 'success',
  });

  return {
    token,
    user: {
      id: userRow.id,
      email: userRow.email,
      name: userRow.name,
      isGuest: false,
      createdAt: userRow.created_at,
    },
    workspace: {
      id: wsRow.id,
      name: wsRow.name,
      slug: wsRow.slug,
      isGuest: Number(wsRow.is_guest) === 1,
      retentionDays: Number(wsRow.retention_days),
      role: wsRow.role,
      createdAt: wsRow.created_at,
    },
  };
}

export async function createGuestWorkspace(): Promise<{ token: string; user: UserDTO; workspace: WorkspaceDTO }> {
  const now = new Date().toISOString();
  const guestSuffix = generateId().slice(0, 8);
  const userId = generateId('usr');
  const workspaceId = generateId('ws');
  const email = `guest-${guestSuffix}@workspace.local`;
  const name = `Guest Analyst (${guestSuffix.slice(0, 4)})`;
  const wsName = 'Guest Assessment Workspace';
  const slug = slugify('guest-workspace');
  const token = generateSessionToken();
  const sessionId = generateId('ses');
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

  await withTransaction(async (tx) => {
    await tx.run(
      `INSERT INTO users (id, email, name, password_hash, is_guest, created_at, updated_at)
       VALUES (?, ?, ?, NULL, 1, ?, ?)`,
      userId,
      email,
      name,
      now,
      now
    );

    await tx.run(
      `INSERT INTO workspaces (id, name, slug, is_guest, retention_days, created_by, created_at, updated_at)
       VALUES (?, ?, ?, 1, 14, ?, ?, ?)`,
      workspaceId,
      wsName,
      slug,
      userId,
      now,
      now
    );

    await tx.run(
      `INSERT INTO workspace_members (id, workspace_id, user_id, role, created_at)
       VALUES (?, ?, ?, 'owner', ?)`,
      generateId('wm'),
      workspaceId,
      userId,
      now
    );

    await tx.run(
      `INSERT INTO sessions (id, user_id, workspace_id, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      sessionId,
      userId,
      workspaceId,
      hashToken(token),
      expiresAt,
      now
    );
  });

  void logActivity({
    workspaceId,
    userId,
    userName: name,
    action: 'workspace.guest_entered',
    resourceType: 'workspace',
    resourceId: workspaceId,
    result: 'success',
  });

  return {
    token,
    user: { id: userId, email, name, isGuest: true, createdAt: now },
    workspace: { id: workspaceId, name: wsName, slug, isGuest: true, retentionDays: 14, role: 'owner', createdAt: now },
  };
}

export async function resolveSessionFromToken(token: string): Promise<AuthContext | null> {
  const db = getDb();
  const tokenHash = hashToken(token);
  const row = await db.get<{
    session_id: string;
    expires_at: string;
    user_id: string;
    email: string;
    user_name: string;
    user_is_guest: number;
    user_created_at: string;
    ws_id: string;
    ws_name: string;
    ws_slug: string;
    ws_is_guest: number;
    retention_days: number;
    ws_created_at: string;
    role: 'owner' | 'admin' | 'analyst' | 'viewer';
  }>(
    `SELECT s.id as session_id, s.expires_at,
            u.id as user_id, u.email, u.name as user_name, u.is_guest as user_is_guest, u.created_at as user_created_at,
            w.id as ws_id, w.name as ws_name, w.slug as ws_slug, w.is_guest as ws_is_guest, w.retention_days, w.created_at as ws_created_at,
            wm.role
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     JOIN workspaces w ON w.id = s.workspace_id
     JOIN workspace_members wm ON wm.workspace_id = w.id AND wm.user_id = u.id
     WHERE s.token_hash = ?`,
    tokenHash
  );

  if (!row) return null;
  if (new Date(row.expires_at).getTime() <= Date.now()) {
    await db.run('DELETE FROM sessions WHERE id = ?', row.session_id);
    return null;
  }

  return {
    sessionId: row.session_id,
    user: {
      id: row.user_id,
      email: row.email,
      name: row.user_name,
      isGuest: Number(row.user_is_guest) === 1,
      createdAt: row.user_created_at,
    },
    workspace: {
      id: row.ws_id,
      name: row.ws_name,
      slug: row.ws_slug,
      isGuest: Number(row.ws_is_guest) === 1,
      retentionDays: Number(row.retention_days),
      role: row.role,
      createdAt: row.ws_created_at,
    },
  };
}

export async function revokeSession(auth: AuthContext): Promise<void> {
  const db = getDb();
  await db.run('DELETE FROM sessions WHERE id = ?', auth.sessionId);
  void logActivity({
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    userName: auth.user.name,
    action: 'user.logout',
    resourceType: 'session',
    resourceId: auth.sessionId,
    result: 'success',
  });
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({
      error: { code: 'UNAUTHORIZED', message: 'Authentication token required.' },
    });
    return;
  }

  const token = authHeader.slice(7).trim();
  resolveSessionFromToken(token)
    .then((context) => {
      if (!context) {
        res.status(401).json({
          error: { code: 'INVALID_SESSION', message: 'Session is invalid or has expired.' },
        });
        return;
      }
      req.auth = context;
      next();
    })
    .catch((err) => {
      next(err);
    });
}

export function requireRole(...allowedRoles: WorkspaceRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    const auth = req.auth;
    if (!auth) {
      res.status(401).json({
        error: { code: 'UNAUTHORIZED', message: 'Authentication token required.' },
      });
      return;
    }

    if (!allowedRoles.includes(auth.workspace.role)) {
      void logActivity({
        workspaceId: auth.workspace.id,
        userId: auth.user.id,
        userName: auth.user.name,
        action: 'authz.denied',
        resourceType: 'route',
        resourceId: `${req.method} ${req.path}`,
        result: 'denied',
        metadata: { role: auth.workspace.role, requiredRoles: allowedRoles },
      });
      res.status(403).json({
        error: {
          code: 'FORBIDDEN',
          message: `Insufficient workspace permissions (${auth.workspace.role}).`,
        },
      });
      return;
    }

    next();
  };
}
