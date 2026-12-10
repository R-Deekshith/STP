import type { Request, Response } from 'express';
import { createApiApp, ensureStpInitialized } from '../server.ts';

const apiApp = createApiApp();

export default async function handler(req: Request, res: Response): Promise<void> {
  await ensureStpInitialized();
  apiApp(req, res);
}
