import type { Request, Response, NextFunction } from 'express';
import { getDb } from '../db/database.ts';

interface RateLimitOptions {
  windowMs: number;
  max: number;
  keyPrefix: string;
}

let cleanupCounter = 0;

/**
 * Shared, atomic rate limiting backed by the configured application database.
 * Unlike an in-memory Map, this is consistent across Vercel function instances.
 */
export function rateLimit(options: RateLimitOptions) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const key = `${options.keyPrefix}:${ip}`;
    const now = Date.now();
    const resetAt = now + options.windowMs;
    const db = getDb();

    db.get<{ request_count: number; reset_at: number }>(
      `INSERT INTO rate_limit_buckets (bucket_key, request_count, reset_at)
       VALUES (?, 1, ?)
       ON CONFLICT(bucket_key) DO UPDATE SET
         request_count = CASE
           WHEN rate_limit_buckets.reset_at <= ? THEN 1
           ELSE rate_limit_buckets.request_count + 1
         END,
         reset_at = CASE
           WHEN rate_limit_buckets.reset_at <= ? THEN ?
           ELSE rate_limit_buckets.reset_at
         END
       RETURNING request_count, reset_at`,
      key,
      resetAt,
      now,
      now,
      resetAt
    )
      .then((bucket) => {
        if (!bucket) {
          res.status(503).json({
            error: {
              code: 'RATE_LIMIT_STORAGE_UNAVAILABLE',
              message: 'Request protection is temporarily unavailable. Please retry shortly.',
            },
          });
          return;
        }

        cleanupCounter += 1;
        if (cleanupCounter % 500 === 0) {
          void db.run('DELETE FROM rate_limit_buckets WHERE reset_at <= ?', now).catch(() => {
            // Expired rows are harmless; a later request retries cleanup.
          });
        }

        if (Number(bucket.request_count) > options.max) {
          const retryAfterSec = Math.ceil((Number(bucket.reset_at) - now) / 1000);
          res.setHeader('Retry-After', String(Math.max(1, retryAfterSec)));
          res.status(429).json({
            error: {
              code: 'RATE_LIMIT_EXCEEDED',
              message: 'Too many requests. Please wait before trying again.',
            },
          });
          return;
        }

        next();
      })
      .catch((error: unknown) => {
        console.error('Shared rate-limit database operation failed:', error);
        res.status(503).json({
          error: {
            code: 'RATE_LIMIT_STORAGE_UNAVAILABLE',
            message: 'Request protection is temporarily unavailable. Please retry shortly.',
          },
        });
      });
  };
}
