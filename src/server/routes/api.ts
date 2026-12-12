import express, { Request, Response, NextFunction } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import multer from 'multer';
import { z } from 'zod';
import { getDb, getRuntimeStatus, isLocalFallbackAllowed, isSupabaseStorageConfigured } from '../db/database.ts';
import {
  AUTHENTICATED_INTEGRATION_IDS,
  getOperationalTestingCategories,
  listWorkspaceProviders,
  refreshProviderStatus,
  updateProviderConfig,
} from '../providers/registry.ts';
import { rateLimit } from '../security/rateLimit.ts';
import { generateId } from '../security/crypto.ts';
import { listActivityLogs, logActivity } from '../services/activityService.ts';
import {
  assessmentEvents,
  cancelAssessment,
  compareAssessments,
  clearAssessmentHistory,
  createAndQueueAssessment,
  deleteAssessment,
  getAssessmentById,
  listAssessments,
} from '../services/assessmentService.ts';
import {
  AuthenticatedRequest,
  loginUser,
  registerUser,
  requireAuth,
  requireRole,
  revokeSession,
} from '../services/authService.ts';
import {
  addRemediationNote,
  getFindingDetail,
  listFindings,
  updateFindingStatus,
} from '../services/findingService.ts';
import {
  configureAndValidateIntegration,
  disconnectIntegration,
  listIntegrations,
  syncIntegrationFindings,
} from '../services/integrationService.ts';
import {
  createProject,
  deleteProject,
  getProjectById,
  listProjects,
  updateProject,
} from '../services/projectService.ts';
import {
  generateReport,
  getReportPayload,
  listReports,
  renderReportCsv,
  renderReportMarkdown,
  renderReportPdfBuffer,
} from '../services/reportService.ts';
import {
  getWritableStorageSubdir,
  listProjectFiles,
  processProjectZipUpload,
  processProjectZipUploadFromStorage,
} from '../services/uploadService.ts';
import { createSignedZipUpload, deleteZipFromSupabaseStorage } from '../services/supabaseStorageService.ts';
import type { IntegrationProvider } from '../../shared/types.ts';

const tmpUploadDir = getWritableStorageSubdir('tmp', 'stp-tmp');

const upload = multer({
  dest: tmpUploadDir,
  // File-size limits are delegated to the storage provider's configurable bucket quota.
  // Production browser uploads bypass this function and use resumable direct-to-Storage uploads.
  limits: { files: 1 },
});

function sendError(res: Response, status: number, code: string, message: string, details?: unknown) {
  res.status(status).json({ error: { code, message, ...(details ? { details } : {}) } });
}

function parseBody<T>(schema: z.ZodType<T>, req: Request, res: Response): T | null {
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    sendError(
      res,
      400,
      'VALIDATION_ERROR',
      parsed.error.issues[0]?.message || 'Invalid request payload.',
      parsed.error.issues
    );
    return null;
  }
  return parsed.data;
}

function asyncHandler(
  fn: (req: AuthenticatedRequest, res: Response, next: NextFunction) => Promise<unknown>
) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

export function createApiRouter(): express.Router {
  const router = express.Router();

  const authRateLimiter = rateLimit({ windowMs: 60_000, max: 30, keyPrefix: 'auth' });
  const apiRateLimiter = rateLimit({ windowMs: 60_000, max: 300, keyPrefix: 'api' });

  router.use(apiRateLimiter);

  router.get('/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'STP',
      timestamp: new Date().toISOString(),
      runtimeStatus: getRuntimeStatus(),
    });
  });

  // --- AUTH ---
  const registerSchema = z.object({
    email: z.string().email().max(160),
    name: z.string().min(2).max(80),
    password: z.string().min(8).max(128),
    workspaceName: z.string().min(2).max(80).optional(),
  });

  router.post(
    '/auth/register',
    authRateLimiter,
    asyncHandler(async (req, res) => {
      const body = parseBody(registerSchema, req, res);
      if (!body) return;
      try {
        const result = await registerUser(body);
        res.status(201).json(result);
      } catch (err) {
        sendError(res, 400, 'REGISTRATION_FAILED', err instanceof Error ? err.message : 'Registration failed.');
      }
    })
  );

  const loginSchema = z.object({
    email: z.string().email().max(160),
    password: z.string().min(1).max(128),
  });

  router.post(
    '/auth/login',
    authRateLimiter,
    asyncHandler(async (req, res) => {
      const body = parseBody(loginSchema, req, res);
      if (!body) return;
      try {
        const result = await loginUser(body);
        res.json(result);
      } catch (err) {
        sendError(res, 401, 'LOGIN_FAILED', err instanceof Error ? err.message : 'Invalid credentials.');
      }
    })
  );

  router.post(
    '/auth/logout',
    requireAuth,
    asyncHandler(async (req, res) => {
      await revokeSession(req.auth!);
      res.json({ success: true });
    })
  );

  router.get('/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({
      user: req.auth!.user,
      workspace: req.auth!.workspace,
      runtimeStatus: getRuntimeStatus(),
    });
  });

  // --- USERS & WORKSPACES ---
  const profileSchema = z.object({
    name: z.string().min(2).max(80),
  });

  router.patch(
    '/users/profile',
    requireAuth,
    asyncHandler(async (req, res) => {
      const body = parseBody(profileSchema, req, res);
      if (!body) return;
      const db = getDb();
      const now = new Date().toISOString();
      await db.run('UPDATE users SET name = ?, updated_at = ? WHERE id = ?', body.name.trim(), now, req.auth!.user.id);
      void logActivity({
        workspaceId: req.auth!.workspace.id,
        userId: req.auth!.user.id,
        userName: body.name.trim(),
        action: 'user.profile_update',
        resourceType: 'user',
        resourceId: req.auth!.user.id,
        result: 'success',
      });
      res.json({ user: { ...req.auth!.user, name: body.name.trim() } });
    })
  );

  router.get('/workspaces/current', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ workspace: req.auth!.workspace, runtimeStatus: getRuntimeStatus() });
  });

  const workspaceUpdateSchema = z.object({
    name: z.string().min(2).max(80).optional(),
    retentionDays: z.number().int().min(7).max(3650).optional(),
  });

  router.patch(
    '/workspaces/current',
    requireAuth,
    requireRole('owner', 'admin'),
    asyncHandler(async (req, res) => {
      const body = parseBody(workspaceUpdateSchema, req, res);
      if (!body) return;
      const db = getDb();
      const now = new Date().toISOString();
      const nextName = body.name?.trim() || req.auth!.workspace.name;
      const nextRetention = body.retentionDays ?? req.auth!.workspace.retentionDays;
      await db.run(
        'UPDATE workspaces SET name = ?, retention_days = ?, updated_at = ? WHERE id = ?',
        nextName,
        nextRetention,
        now,
        req.auth!.workspace.id
      );
      void logActivity({
        workspaceId: req.auth!.workspace.id,
        userId: req.auth!.user.id,
        userName: req.auth!.user.name,
        action: 'workspace.settings_update',
        resourceType: 'workspace',
        resourceId: req.auth!.workspace.id,
        result: 'success',
        metadata: { retentionDays: nextRetention },
      });
      res.json({ workspace: { ...req.auth!.workspace, name: nextName, retentionDays: nextRetention } });
    })
  );

  // --- DASHBOARD OVERVIEW ---
  router.get(
    '/dashboard/overview',
    requireAuth,
    asyncHandler(async (req, res) => {
      const wsId = req.auth!.workspace.id;
      const db = getDb();

      const [projects, assessments, scanners, integrations, activityRes, sevCounts, fixedRow, totalRow, critRes] =
        await Promise.all([
          listProjects(wsId),
          listAssessments(wsId),
          listWorkspaceProviders(wsId, false),
          listIntegrations(wsId),
          listActivityLogs(wsId, { limit: 10 }),
          db.all<{ severity: string; cnt: number | string }>(
            `SELECT severity, COUNT(*) as cnt
             FROM findings
             WHERE workspace_id = ? AND status NOT IN ('Resolved', 'False Positive')
             GROUP BY severity`,
            wsId
          ),
          db.get<{ cnt: number | string }>(
            `SELECT COUNT(*) as cnt FROM findings WHERE workspace_id = ? AND status = 'Resolved'`,
            wsId
          ),
          db.get<{ cnt: number | string }>(`SELECT COUNT(*) as cnt FROM findings WHERE workspace_id = ?`, wsId),
          listFindings(wsId, { severity: 'Critical', limit: 6 }),
        ]);

      const severityBreakdown = { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
      for (const r of sevCounts) {
        if (r.severity in severityBreakdown) {
          severityBreakdown[r.severity as keyof typeof severityBreakdown] = Number(r.cnt);
        }
      }

      const trendPoints = assessments
        .slice(0, 10)
        .reverse()
        .map((a) => ({
          assessmentId: a.id,
          label: a.name.slice(0, 18),
          date: a.createdAt.slice(0, 10),
          critical: a.summary.critical,
          high: a.summary.high,
          medium: a.summary.medium,
          low: a.summary.low,
          total: a.summary.totalFindings,
        }));

      const projectsRequiringAttention = projects
        .filter((p) => (p.criticalCount ?? 0) > 0 || (p.highCount ?? 0) > 0)
        .slice(0, 5);

      res.json({
        runtimeStatus: getRuntimeStatus(),
        stats: {
          totalProjects: projects.length,
          totalAssessments: assessments.length,
          totalFindings: Number(totalRow?.cnt ?? 0),
          criticalFindings: severityBreakdown.Critical,
          highFindings: severityBreakdown.High,
          mediumFindings: severityBreakdown.Medium,
          lowFindings: severityBreakdown.Low,
          fixedFindings: Number(fixedRow?.cnt ?? 0),
          availableScanners: scanners.filter((s) => s.status === 'Available' || s.status === 'Connected').length,
          totalScanners: scanners.length,
          connectedIntegrations: integrations.filter((i) => i.status === 'Connected').length,
        },
        severityBreakdown,
        operationalCategories: getOperationalTestingCategories(scanners),
        trendPoints,
        recentAssessments: assessments.slice(0, 6),
        recentActivity: activityRes.items,
        projectsRequiringAttention,
        recentCriticalFindings: critRes.items,
        scanners: scanners.map((s) => ({
          id: s.id,
          name: s.name,
          category: s.category,
          status: s.status,
          integrationMethod: s.integrationMethod,
          capabilityMode: s.capabilityMode,
        })),
      });
    })
  );

  // --- PROJECTS ---
  const projectTypes = z.enum([
    'Source Code',
    'Web Application',
    'API',
    'Infrastructure',
    'Container',
    'TLS/SSL Target',
  ]);

  const createProjectSchema = z.object({
    name: z.string().min(2).max(120),
    description: z.string().max(1000).optional(),
    projectType: projectTypes,
    repositoryUrl: z.string().url().max(300).nullable().optional().or(z.literal('')),
    repositoryBranch: z.string().max(120).nullable().optional(),
    targetUrl: z.string().max(300).nullable().optional(),
    scopeNotes: z.string().max(1000).optional(),
    allowedTargets: z.array(z.string().max(255)).max(50).optional(),
  });

  router.get(
    '/projects',
    requireAuth,
    asyncHandler(async (req, res) => {
      res.json({ items: await listProjects(req.auth!.workspace.id) });
    })
  );

  router.post(
    '/projects',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      const body = parseBody(createProjectSchema, req, res);
      if (!body) return;
      try {
        const project = await createProject(req.auth!, {
          ...body,
          repositoryUrl: body.repositoryUrl || null,
        });
        res.status(201).json({ project });
      } catch (err) {
        sendError(res, 400, 'PROJECT_CREATE_ERROR', err instanceof Error ? err.message : 'Failed to create project.');
      }
    })
  );

  router.get(
    '/projects/:id',
    requireAuth,
    asyncHandler(async (req, res) => {
      const project = await getProjectById(req.auth!.workspace.id, String(req.params.id));
      if (!project) {
        return sendError(res, 404, 'PROJECT_NOT_FOUND', 'Project not found.');
      }
      const [files, assessments, findings] = await Promise.all([
        listProjectFiles(req.auth!.workspace.id, project.id),
        listAssessments(req.auth!.workspace.id, project.id),
        listFindings(req.auth!.workspace.id, { projectId: project.id, limit: 100 }),
      ]);
      res.json({ project, files, assessments, findings: findings.items });
    })
  );

  const updateProjectSchema = createProjectSchema.partial().extend({
    status: z.enum(['active', 'archived']).optional(),
  });

  router.patch(
    '/projects/:id',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      const body = parseBody(updateProjectSchema, req, res);
      if (!body) return;
      try {
        const project = await updateProject(req.auth!, String(req.params.id), {
          ...body,
          repositoryUrl: body.repositoryUrl === '' ? null : body.repositoryUrl,
        });
        res.json({ project });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Failed to update project.';
        const status = msg.toLowerCase().includes('not found') ? 404 : 400;
        sendError(res, status, 'PROJECT_UPDATE_ERROR', msg);
      }
    })
  );

  router.delete(
    '/projects/:id',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      try {
        await deleteProject(req.auth!, String(req.params.id));
        res.json({ success: true });
      } catch (err) {
        sendError(res, 404, 'PROJECT_DELETE_ERROR', err instanceof Error ? err.message : 'Failed to delete project.');
      }
    })
  );

  // --- UPLOADS ---
  const createZipUploadSchema = z.object({
    originalFilename: z.string().min(1).max(255),
  });
  const completeZipUploadSchema = z.object({
    fileId: z.string().min(1).max(100),
  });

  router.post(
    '/uploads/projects/:projectId/zip/sign',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      const body = parseBody(createZipUploadSchema, req, res);
      if (!body) return;

      const projectId = String(req.params.projectId);
      const project = await getDb().get<{ id: string }>(
        'SELECT id FROM projects WHERE id = ? AND workspace_id = ?',
        projectId,
        req.auth!.workspace.id
      );
      if (!project) return sendError(res, 404, 'PROJECT_NOT_FOUND', 'Project not found in your workspace.');

      const originalFilename = path.basename(body.originalFilename.replace(/\\/g, '/'));
      if (!originalFilename.toLowerCase().endsWith('.zip')) {
        return sendError(res, 400, 'INVALID_FORMAT', 'Only .zip source archives are supported.');
      }

      if (!isSupabaseStorageConfigured()) {
        if (!isLocalFallbackAllowed()) {
          return sendError(res, 503, 'STORAGE_UNAVAILABLE', 'Direct archive storage is not configured.');
        }
        return res.json({ mode: 'server' });
      }

      const now = new Date();
      const expiredUploads = await getDb().all<{ object_path: string }>(
        'SELECT object_path FROM project_upload_sessions WHERE expires_at <= ?',
        now.toISOString()
      );
      await Promise.all(
        expiredUploads.map((item) => deleteZipFromSupabaseStorage(item.object_path).catch(() => {}))
      );
      await getDb().run('DELETE FROM project_upload_sessions WHERE expires_at <= ?', now.toISOString());

      const fileId = generateId('file');
      const signed = await createSignedZipUpload({
        workspaceId: req.auth!.workspace.id,
        projectId,
        fileId,
      });
      const expiresAt = new Date(now.getTime() + 90 * 60 * 1000).toISOString();

      try {
        await getDb().run(
          `INSERT INTO project_upload_sessions
            (id, workspace_id, project_id, object_path, original_filename, uploaded_by, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          fileId,
          req.auth!.workspace.id,
          projectId,
          signed.objectPath,
          originalFilename,
          req.auth!.user.id,
          now.toISOString(),
          expiresAt
        );
      } catch (error) {
        // A signed URL that could not be registered must not leave an untracked upload target.
        await deleteZipFromSupabaseStorage(signed.objectPath).catch(() => {});
        throw error;
      }

      res.json({
        mode: 'supabase_tus',
        fileId,
        endpoint: signed.endpoint,
        token: signed.token,
        bucket: signed.bucket,
        objectPath: signed.objectPath,
      });
    })
  );

  router.post(
    '/uploads/projects/:projectId/zip/complete',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      const body = parseBody(completeZipUploadSchema, req, res);
      if (!body) return;

      const session = await getDb().get<{
        id: string;
        original_filename: string;
        object_path: string;
      }>(
        `SELECT id, original_filename, object_path
         FROM project_upload_sessions
         WHERE id = ? AND workspace_id = ? AND project_id = ? AND uploaded_by = ? AND expires_at > ?`,
        body.fileId,
        req.auth!.workspace.id,
        String(req.params.projectId),
        req.auth!.user.id,
        new Date().toISOString()
      );
      if (!session) {
        return sendError(res, 404, 'UPLOAD_SESSION_NOT_FOUND', 'Upload session expired or does not belong to this project.');
      }

      try {
        const fileRecord = await processProjectZipUploadFromStorage({
          auth: req.auth!,
          projectId: String(req.params.projectId),
          fileId: session.id,
          originalFilename: session.original_filename,
          storageObjectPath: session.object_path,
        });
        await getDb().run('DELETE FROM project_upload_sessions WHERE id = ?', session.id);
        res.status(201).json({ file: fileRecord });
      } catch (err) {
        await getDb().run('DELETE FROM project_upload_sessions WHERE id = ?', session.id).catch(() => {});
        sendError(res, 400, 'ARCHIVE_REJECTED', err instanceof Error ? err.message : 'Archive validation failed.');
      }
    })
  );

  // Local-development fallback. Production browser uploads go directly to Supabase Storage
  // using the signed resumable endpoint above, bypassing Vercel's function request-body limit.
  router.post(
    '/uploads/projects/:projectId/zip',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    (req, res, next) => {
      if (process.env.VERCEL || process.env.VERCEL_ENV) {
        return sendError(res, 400, 'DIRECT_UPLOAD_REQUIRED', 'Use the secure direct-to-Storage upload flow.');
      }
      next();
    },
    upload.single('archive'),
    asyncHandler(async (req, res) => {
      if (!req.file) {
        return sendError(res, 400, 'NO_FILE', 'Please select a .zip archive file to upload.');
      }

      const tempPath = req.file.path;
      const originalName = path.basename((req.file.originalname || 'archive.zip').replace(/\\/g, '/'));
      if (!originalName.toLowerCase().endsWith('.zip')) {
        if (fs.existsSync(tempPath)) fs.rmSync(tempPath, { force: true });
        return sendError(res, 400, 'INVALID_FORMAT', 'Only .zip source archives are supported.');
      }

      try {
        const fileRecord = await processProjectZipUpload({
          auth: req.auth!,
          projectId: String(req.params.projectId),
          tempFilePath: tempPath,
          originalFilename: originalName,
          archiveSizeBytes: req.file.size,
        });
        res.status(201).json({ file: fileRecord });
      } catch (err) {
        sendError(res, 400, 'ARCHIVE_REJECTED', err instanceof Error ? err.message : 'Archive validation failed.');
      } finally {
        if (fs.existsSync(tempPath)) fs.rmSync(tempPath, { force: true });
      }
    })
  );

  // --- PROVIDERS / SCANNER REGISTRY ---
  router.get(
    '/scanners',
    requireAuth,
    asyncHandler(async (req, res) => {
      const refresh = req.query.refresh === 'true';
      const scanners = await listWorkspaceProviders(req.auth!.workspace.id, refresh);
      res.json({
        items: scanners,
        operationalCategories: getOperationalTestingCategories(scanners),
      });
    })
  );

  router.post(
    '/scanners/:id/refresh',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      try {
        const scanner = await refreshProviderStatus(req.auth!.workspace.id, String(req.params.id));
        void logActivity({
          workspaceId: req.auth!.workspace.id,
          userId: req.auth!.user.id,
          userName: req.auth!.user.name,
          action: 'provider.check_status',
          resourceType: 'provider',
          resourceId: scanner.id,
          result: scanner.connected ? 'success' : 'failure',
          metadata: { status: scanner.status, version: scanner.version },
        });
        res.json({ scanner });
      } catch (err) {
        sendError(res, 404, 'PROVIDER_NOT_FOUND', err instanceof Error ? err.message : 'Provider check failed.');
      }
    })
  );

  router.put(
    '/scanners/:id/config',
    requireAuth,
    requireRole('owner', 'admin'),
    asyncHandler(async (req, res) => {
      const configSchema = z.object({ configuration: z.record(z.string(), z.unknown()) });
      const body = parseBody(configSchema, req, res);
      if (!body) return;
      try {
        await updateProviderConfig(req.auth!, String(req.params.id), body.configuration);
        const scanner = await refreshProviderStatus(req.auth!.workspace.id, String(req.params.id));
        res.json({ scanner });
      } catch (err) {
        sendError(res, 400, 'PROVIDER_CONFIG_ERROR', err instanceof Error ? err.message : 'Failed to save configuration.');
      }
    })
  );

  // --- ASSESSMENTS ---
  router.get(
    '/assessments',
    requireAuth,
    asyncHandler(async (req, res) => {
      const projectId = typeof req.query.projectId === 'string' ? req.query.projectId : undefined;
      res.json({ items: await listAssessments(req.auth!.workspace.id, projectId) });
    })
  );

  const createAssessmentSchema = z.object({
    projectId: z.string().min(1),
    name: z.string().min(2).max(160),
    categories: z.array(z.string()).min(1),
    scannerIds: z.array(z.string().min(1)).min(1),
    authorizationConfirmed: z.boolean(),
    configuration: z.record(z.string(), z.unknown()).optional(),
  });

  router.post(
    '/assessments',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      const body = parseBody(createAssessmentSchema, req, res);
      if (!body) return;
      try {
        const assessment = await createAndQueueAssessment(req.auth!, {
          projectId: body.projectId,
          name: body.name,
          categories: body.categories as Parameters<typeof createAndQueueAssessment>[1]['categories'],
          scannerIds: body.scannerIds,
          authorizationConfirmed: body.authorizationConfirmed,
          configuration: body.configuration,
        });
        res.status(202).json({ assessment });
      } catch (err) {
        sendError(res, 400, 'ASSESSMENT_START_ERROR', err instanceof Error ? err.message : 'Failed to start assessment.');
      }
    })
  );


  router.delete(
    '/assessments',
    requireAuth,
    requireRole('owner', 'admin'),
    asyncHandler(async (req, res) => {
      try {
        const result = await clearAssessmentHistory(req.auth!);
        res.json({ success: true, ...result, dataRetained: true });
      } catch (err) {
        sendError(res, 400, 'ASSESSMENT_HISTORY_CLEAR_ERROR', err instanceof Error ? err.message : 'Unable to clear assessment history.');
      }
    })
  );

  router.delete(
    '/assessments/:id',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      try {
        await deleteAssessment(req.auth!, String(req.params.id));
        res.json({ success: true, dataRetained: true });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unable to delete assessment.';
        sendError(res, message === 'Assessment not found.' ? 404 : 400, 'ASSESSMENT_DELETE_ERROR', message);
      }
    })
  );

  router.get(
    '/assessments/compare',
    requireAuth,
    asyncHandler(async (req, res) => {
      const baselineId = typeof req.query.baselineId === 'string' ? req.query.baselineId : '';
      const currentId = typeof req.query.currentId === 'string' ? req.query.currentId : '';
      if (!baselineId || !currentId) {
        return sendError(res, 400, 'MISSING_PARAMS', 'baselineId and currentId query parameters are required.');
      }
      try {
        const comparison = await compareAssessments(req.auth!.workspace.id, baselineId, currentId);
        res.json({ comparison });
      } catch (err) {
        sendError(res, 400, 'COMPARE_ERROR', err instanceof Error ? err.message : 'Comparison failed.');
      }
    })
  );

  router.get(
    '/assessments/:id',
    requireAuth,
    asyncHandler(async (req, res) => {
      const assessment = await getAssessmentById(req.auth!.workspace.id, String(req.params.id));
      if (!assessment) return sendError(res, 404, 'ASSESSMENT_NOT_FOUND', 'Assessment not found.');
      res.json({ assessment });
    })
  );

  router.post(
    '/assessments/:id/cancel',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      try {
        const assessment = await cancelAssessment(req.auth!, String(req.params.id));
        res.json({ assessment });
      } catch (err) {
        sendError(res, 400, 'CANCEL_ERROR', err instanceof Error ? err.message : 'Unable to cancel assessment.');
      }
    })
  );

  router.get(
    '/assessments/:id/stream',
    requireAuth,
    asyncHandler(async (req, res) => {
      const auth = req.auth!;
      const assessmentId = String(req.params.id);
      const current = await getAssessmentById(auth.workspace.id, assessmentId);
      if (!current) {
        return sendError(res, 404, 'ASSESSMENT_NOT_FOUND', 'Assessment not found.');
      }

      res.setHeader('Content-Type', 'text/event-stream');
      res.setHeader('Cache-Control', 'no-cache');
      res.setHeader('Connection', 'keep-alive');
      res.flushHeaders();

      res.write(`data: ${JSON.stringify(current)}\n\n`);

      const onUpdate = (dto: unknown) => {
        res.write(`data: ${JSON.stringify(dto)}\n\n`);
      };

      const eventKey = `assessment:${assessmentId}`;
      assessmentEvents.on(eventKey, onUpdate);
      const heartbeat = setInterval(() => {
        res.write(': keepalive\n\n');
      }, 15000);

      req.on('close', () => {
        clearInterval(heartbeat);
        assessmentEvents.off(eventKey, onUpdate);
      });
    })
  );

  // --- FINDINGS ---
  router.get(
    '/findings',
    requireAuth,
    asyncHandler(async (req, res) => {
      const q = req.query;
      const parsedLimit = typeof q.limit === 'string' ? Number.parseInt(q.limit, 10) : 50;
      const parsedOffset = typeof q.offset === 'string' ? Number.parseInt(q.offset, 10) : 0;
      const result = await listFindings(req.auth!.workspace.id, {
        projectId: typeof q.projectId === 'string' ? q.projectId : undefined,
        assessmentId: typeof q.assessmentId === 'string' ? q.assessmentId : undefined,
        severity: typeof q.severity === 'string' ? q.severity : undefined,
        status: typeof q.status === 'string' ? q.status : undefined,
        category: typeof q.category === 'string' ? q.category : undefined,
        scannerId: typeof q.scannerId === 'string' ? q.scannerId : undefined,
        search: typeof q.search === 'string' ? q.search : undefined,
        sortBy:
          q.sortBy === 'lastDetectedAt' || q.sortBy === 'firstDetectedAt' || q.sortBy === 'title'
            ? q.sortBy
            : 'severity',
        sortDir: q.sortDir === 'asc' ? 'asc' : 'desc',
        limit: Number.isFinite(parsedLimit) ? parsedLimit : 50,
        offset: Number.isFinite(parsedOffset) ? parsedOffset : 0,
      });
      res.json(result);
    })
  );

  const statusUpdateSchema = z.object({
    findingIds: z.array(z.string().min(1)).min(1).max(200),
    status: z.enum(['Open', 'In Review', 'Confirmed', 'False Positive', 'Accepted Risk', 'Resolved']),
  });

  router.patch(
    '/findings/status',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      const body = parseBody(statusUpdateSchema, req, res);
      if (!body) return;
      const updatedCount = await updateFindingStatus(req.auth!, body.findingIds, body.status);
      res.json({ updatedCount });
    })
  );

  router.get(
    '/findings/:id',
    requireAuth,
    asyncHandler(async (req, res) => {
      const detail = await getFindingDetail(req.auth!.workspace.id, String(req.params.id));
      if (!detail) return sendError(res, 404, 'FINDING_NOT_FOUND', 'Finding not found.');
      res.json(detail);
    })
  );

  const noteSchema = z.object({ content: z.string().min(2).max(2000) });
  router.post(
    '/findings/:id/notes',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      const body = parseBody(noteSchema, req, res);
      if (!body) return;
      try {
        const note = await addRemediationNote(req.auth!, String(req.params.id), body.content);
        res.status(201).json({ note });
      } catch (err) {
        sendError(res, 404, 'NOTE_ERROR', err instanceof Error ? err.message : 'Unable to add note.');
      }
    })
  );

  // --- EXTERNAL SECURITY API INTEGRATIONS ---
  router.get(
    '/integrations',
    requireAuth,
    asyncHandler(async (req, res) => {
      res.json({ items: await listIntegrations(req.auth!.workspace.id) });
    })
  );

  const connectIntegrationSchema = z.object({
    token: z.string().max(1200).optional(),
    config: z.object({
      organization: z.string().max(160).optional(),
      groupId: z.string().max(160).optional(),
      projectKey: z.string().max(160).optional(),
      repoOwner: z.string().max(120).optional(),
      repoName: z.string().max(120).optional(),
      targetId: z.string().max(160).optional(),
      applicationToken: z.string().max(300).optional(),
      deploymentSlug: z.string().max(160).optional(),
      domainId: z.string().max(160).optional(),
      containerRepoId: z.string().max(160).optional(),
      baseUrl: z.string().max(300).optional(),
    }),
  });

  router.post(
    '/integrations/:provider/connect',
    requireAuth,
    requireRole('owner', 'admin'),
    asyncHandler(async (req, res) => {
      const provider = String(req.params.provider) as IntegrationProvider;
      if (!AUTHENTICATED_INTEGRATION_IDS.includes(provider)) {
        return sendError(res, 404, 'PROVIDER_NOT_FOUND', 'Unknown integration provider.');
      }
      const body = parseBody(connectIntegrationSchema, req, res);
      if (!body) return;
      try {
        const integration = await configureAndValidateIntegration(req.auth!, provider, body);
        res.json({ integration });
      } catch (err) {
        sendError(res, 400, 'INTEGRATION_CONNECT_ERROR', err instanceof Error ? err.message : 'Connection failed.');
      }
    })
  );

  const syncSchema = z.object({ projectId: z.string().min(1) });
  router.post(
    '/integrations/:provider/sync',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      const provider = String(req.params.provider) as IntegrationProvider;
      if (!AUTHENTICATED_INTEGRATION_IDS.includes(provider)) {
        return sendError(res, 404, 'PROVIDER_NOT_FOUND', 'Unknown integration provider.');
      }
      const body = parseBody(syncSchema, req, res);
      if (!body) return;
      try {
        const result = await syncIntegrationFindings(req.auth!, provider, body.projectId);
        res.json(result);
      } catch (err) {
        sendError(res, 400, 'INTEGRATION_SYNC_ERROR', err instanceof Error ? err.message : 'Synchronization failed.');
      }
    })
  );

  router.delete(
    '/integrations/:provider',
    requireAuth,
    requireRole('owner', 'admin'),
    asyncHandler(async (req, res) => {
      const provider = String(req.params.provider) as IntegrationProvider;
      if (!AUTHENTICATED_INTEGRATION_IDS.includes(provider)) {
        return sendError(res, 404, 'PROVIDER_NOT_FOUND', 'Unknown integration provider.');
      }
      await disconnectIntegration(req.auth!, provider);
      res.json({ success: true });
    })
  );

  // --- REPORTS ---
  router.get(
    '/reports',
    requireAuth,
    asyncHandler(async (req, res) => {
      res.json({ items: await listReports(req.auth!.workspace.id) });
    })
  );

  const createReportSchema = z.object({
    title: z.string().min(3).max(160),
    scopeType: z.enum(['assessment', 'project', 'multi_assessment', 'selected_findings', 'workspace_posture']),
    projectId: z.string().nullable().optional(),
    assessmentIds: z.array(z.string().min(1)).max(200).optional(),
    findingIds: z.array(z.string().min(1)).max(200).optional(),
  });

  router.post(
    '/reports',
    requireAuth,
    requireRole('owner', 'admin', 'analyst'),
    asyncHandler(async (req, res) => {
      const body = parseBody(createReportSchema, req, res);
      if (!body) return;
      try {
        const report = await generateReport(req.auth!, body);
        res.status(201).json({ report });
      } catch (err) {
        sendError(res, 400, 'REPORT_CREATE_ERROR', err instanceof Error ? err.message : 'Failed to generate report.');
      }
    })
  );

  router.get(
    '/reports/:id/preview',
    requireAuth,
    asyncHandler(async (req, res) => {
      const payload = await getReportPayload(req.auth!.workspace.id, String(req.params.id));
      if (!payload) return sendError(res, 404, 'REPORT_NOT_FOUND', 'Report not found.');
      res.json({ payload });
    })
  );

  router.get(
    '/reports/:id/export',
    requireAuth,
    asyncHandler(async (req, res) => {
      const payload = await getReportPayload(req.auth!.workspace.id, String(req.params.id));
      if (!payload) return sendError(res, 404, 'REPORT_NOT_FOUND', 'Report not found.');

      const format = typeof req.query.format === 'string' ? req.query.format.toLowerCase() : 'json';
      const safeFilename = payload.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 48) || 'stp-report';

      if (format === 'json') {
        res.setHeader('Content-Type', 'application/json');
        res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}.json"`);
        return res.send(JSON.stringify(payload, null, 2));
      }

      if (format === 'markdown' || format === 'md') {
        res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}.md"`);
        return res.send(renderReportMarkdown(payload));
      }

      if (format === 'csv') {
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}.csv"`);
        return res.send(renderReportCsv(payload));
      }

      if (format === 'pdf') {
        const pdfBuffer = await renderReportPdfBuffer(payload);
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}.pdf"`);
        return res.send(pdfBuffer);
      }

      return sendError(res, 400, 'INVALID_FORMAT', 'Supported export formats: pdf, json, markdown, csv.');
    })
  );

  // --- ACTIVITY LOGS ---
  router.get(
    '/activity',
    requireAuth,
    asyncHandler(async (req, res) => {
      const q = req.query;
      const parsedLimit = typeof q.limit === 'string' ? Number.parseInt(q.limit, 10) : 50;
      const parsedOffset = typeof q.offset === 'string' ? Number.parseInt(q.offset, 10) : 0;
      const result = await listActivityLogs(req.auth!.workspace.id, {
        limit: Number.isFinite(parsedLimit) ? parsedLimit : 50,
        offset: Number.isFinite(parsedOffset) ? parsedOffset : 0,
        action: typeof q.action === 'string' ? q.action : undefined,
        result: typeof q.result === 'string' ? q.result : undefined,
        search: typeof q.search === 'string' ? q.search : undefined,
      });
      res.json(result);
    })
  );

  router.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof multer.MulterError) {
      return sendError(res, 400, 'UPLOAD_ERROR', err.message);
    }
    console.error('Unhandled API error:', err);
    return sendError(res, 500, 'INTERNAL_ERROR', 'An unexpected server error occurred.');
  });

  return router;
}
