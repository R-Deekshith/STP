import './instrument.ts';
import express from 'express';
import * as Sentry from '@sentry/node';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import helmet from 'helmet';
import {
  assertPersistenceConfiguration,
  getRuntimeStatus,
  verifyDatabaseConnection,
} from './src/server/db/database.ts';
import { runMigrations } from './src/server/db/migrations.ts';
import { syncProviderRegistryTable } from './src/server/providers/registry.ts';
import { createApiRouter } from './src/server/routes/api.ts';
import { redactSensitiveText } from './src/server/security/crypto.ts';
import { verifySupabaseStorageConnection } from './src/server/services/supabaseStorageService.ts';

dotenv.config();

let initPromise: Promise<void> | null = null;
let initCompleted = false;
let lastInitError: string | null = null;

export function ensureStpInitialized(): Promise<void> {
  if (initCompleted) {
    return Promise.resolve();
  }
  if (!initPromise) {
    initPromise = (async () => {
      assertPersistenceConfiguration();
      await verifyDatabaseConnection();
      await verifySupabaseStorageConnection();
      await runMigrations();
      await syncProviderRegistryTable();
      initCompleted = true;
      lastInitError = null;
    })().catch((err) => {
      initPromise = null;
      initCompleted = false;
      const msg = err instanceof Error ? err.message : String(err);
      lastInitError = redactSensitiveText(msg);
      throw err;
    });
  }
  return initPromise;
}

function isOriginAllowed(origin: string, reqHost?: string): boolean {
  try {
    const originUrl = new URL(origin);
    if (reqHost && originUrl.host.toLowerCase() === reqHost.toLowerCase()) {
      return true;
    }
    const appUrl = process.env.APP_URL?.trim();
    if (appUrl && !appUrl.startsWith('MY_')) {
      try {
        if (new URL(appUrl).origin === originUrl.origin) return true;
      } catch {
        // ignore invalid APP_URL
      }
    }
    const vercelUrl = process.env.VERCEL_URL?.trim();
    if (vercelUrl && originUrl.host.toLowerCase() === vercelUrl.toLowerCase()) {
      return true;
    }
    if (
      process.env.NODE_ENV !== 'production' &&
      (originUrl.hostname === 'localhost' || originUrl.hostname === '127.0.0.1')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function createApiApp(): express.Express {
  const app = express();
  app.set('trust proxy', true);

  const isProduction = process.env.NODE_ENV === 'production';
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          baseUri: ["'self'"],
          connectSrc: [
            "'self'",
            'https://*.supabase.co',
            'wss://*.supabase.co',
            ...(!isProduction ? ['http://localhost:*', 'ws://localhost:*'] : []),
          ],
          fontSrc: ["'self'", 'data:', 'https://fonts.gstatic.com'],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          imgSrc: ["'self'", 'data:', 'blob:', 'https://*.supabase.co'],
          objectSrc: ["'none'"],
          scriptSrc: ["'self'", ...(!isProduction ? ["'unsafe-inline'", "'unsafe-eval'"] : [])],
          styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
          ...(isProduction ? { upgradeInsecureRequests: [] } : {}),
        },
      },
      frameguard: { action: 'deny' },
      crossOriginEmbedderPolicy: false,
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    })
  );

  app.use('/api/v1', (req, res, next) => {
    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
    if (origin) {
      const hostHeader =
        (typeof req.headers['x-forwarded-host'] === 'string' ? req.headers['x-forwarded-host'] : undefined) ||
        req.headers.host;
      if (isOriginAllowed(origin, hostHeader)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Authorization,Content-Type');
      } else if (req.method === 'OPTIONS') {
        res.status(403).end();
        return;
      }
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  app.use(express.json({ limit: '2mb' }));
  app.use(express.urlencoded({ extended: false }));

  app.get('/api/v1/health', async (_req, res) => {
    if (!initCompleted) {
      try {
        await ensureStpInitialized();
      } catch {
        // keep degraded details in lastInitError
      }
    }
    res.json({
      status: lastInitError ? 'degraded' : 'ok',
      service: 'STP',
      timestamp: new Date().toISOString(),
      runtimeStatus: getRuntimeStatus(),
      ...(lastInitError ? { initializationError: lastInitError } : {}),
    });
  });

  app.use('/api/v1', async (_req, res, next) => {
    if (initCompleted) {
      next();
      return;
    }
    try {
      await ensureStpInitialized();
      next();
    } catch (err) {
      const msg = redactSensitiveText(err instanceof Error ? err.message : 'Service initialization failed.');
      res.status(503).json({
        error: {
          code: 'SERVICE_INITIALIZATION_ERROR',
          message: msg,
        },
      });
    }
  });

  app.use('/api/v1', createApiRouter());
  Sentry.setupExpressErrorHandler(app);
  return app;
}

export async function createStpServer() {
  try {
    await ensureStpInitialized();
  } catch (err) {
    if (process.env.NODE_ENV === 'production') {
      throw err;
    }
    const msg = redactSensitiveText(err instanceof Error ? err.message : String(err));
    console.error(`STP initialization warning (dev server staying online for diagnostics): ${msg}`);
  }
  const app = createApiApp();

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Production build not found. Run npm run build first.');
      }
    });
  }

  return app;
}

const isDirectEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  const port = Number.parseInt(process.env.PORT || '3000', 10);
  createStpServer()
    .then((app) => {
      app.listen(port, '0.0.0.0', () => {
        console.log(`STP server ready at http://localhost:${port}/`);
        console.log(`Network binding: 0.0.0.0:${port}`);
      });
    })
    .catch((err) => {
      console.error('Failed to start STP server:', redactSensitiveText(err instanceof Error ? err.message : String(err)));
      process.exit(1);
    });
}
