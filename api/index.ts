import type { Request, Response } from 'express';
import { createApiApp, ensureStpInitialized } from '../server.ts';

const apiApp = createApiApp();

export default async function handler(req: Request, res: Response): Promise<void> {
  try {
    await ensureStpInitialized();
  } catch {
    // createApiApp() exposes degraded health diagnostics or returns 503 JSON cleanly
  }
  apiApp(req, res);
}
