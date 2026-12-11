import fs from 'node:fs';
import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import { isLocalFallbackAllowed, isSupabaseStorageConfigured } from '../db/database.ts';

let supabaseClient: SupabaseClient | null = null;
let cachedClientConfigKey: string | null = null;

function stripWrappingQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
    (trimmed.startsWith('`') && trimmed.endsWith('`'))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

export function normalizeSupabaseUrl(rawUrl: string): string {
  const cleaned = stripWrappingQuotes(rawUrl);
  if (!cleaned) {
    throw new Error('SUPABASE_URL is empty.');
  }

  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error('SUPABASE_URL must be a valid https://<project-ref>.supabase.co URL.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(
      'SUPABASE_URL must be an HTTP/HTTPS Project URL (e.g., https://<project-ref>.supabase.co), not a PostgreSQL connection string.'
    );
  }

  if (
    (parsed.hostname === 'supabase.com' || parsed.hostname === 'app.supabase.com') &&
    parsed.pathname.startsWith('/dashboard')
  ) {
    throw new Error(
      'SUPABASE_URL points to the Supabase Dashboard webpage instead of your Project API URL (https://<project-ref>.supabase.co).'
    );
  }

  // Strip common copied service path suffixes (such as /rest/v1 or /storage/v1/s3) while preserving origin
  const strippedPath = parsed.pathname
    .replace(/\/(?:rest|storage|auth|functions|realtime|graphql)\/v1(?:\/.*)?$/i, '')
    .replace(/\/+$/, '');

  return `${parsed.origin}${strippedPath}`;
}

function getBucketName(): string {
  return stripWrappingQuotes(process.env.SUPABASE_STORAGE_BUCKET || 'stp-archives') || 'stp-archives';
}

function getSupabaseClient(): SupabaseClient {
  const rawUrl = process.env.SUPABASE_URL?.trim();
  const rawKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim();
  if (!rawUrl || !rawKey) {
    throw new Error('SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are not configured.');
  }
  const url = normalizeSupabaseUrl(rawUrl);
  const key = stripWrappingQuotes(rawKey);
  const configKey = `${url}\0${key}`;
  if (supabaseClient && cachedClientConfigKey === configKey) {
    return supabaseClient;
  }
  supabaseClient = createClient(url, key, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  cachedClientConfigKey = configKey;
  return supabaseClient;
}

export async function verifySupabaseStorageConnection(): Promise<void> {
  if (!isSupabaseStorageConfigured()) {
    if (!isLocalFallbackAllowed()) {
      throw new Error('Supabase Storage (SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY) is required in production mode.');
    }
    return;
  }

  const client = getSupabaseClient();
  const bucket = getBucketName();
  const { data: buckets, error: listErr } = await client.storage.listBuckets();
  if (listErr) {
    throw new Error(`Supabase Storage connection verification failed: ${listErr.message}`);
  }
  if (!buckets?.some((b) => b.name === bucket)) {
    const { error: createErr } = await client.storage.createBucket(bucket, { public: false });
    if (createErr) {
      throw new Error(`Failed to initialize private Supabase Storage bucket "${bucket}": ${createErr.message}`);
    }
  }
}

export async function uploadZipToSupabaseStorage(params: {
  workspaceId: string;
  projectId: string;
  fileId: string;
  zipFilePath: string;
}): Promise<{ backend: 'supabase' | 'local_temp'; objectPath: string | null }> {
  if (!isSupabaseStorageConfigured()) {
    if (!isLocalFallbackAllowed()) {
      throw new Error('Production mode forbids falling back to local temporary storage when Supabase Storage is unconfigured.');
    }
    return { backend: 'local_temp', objectPath: null };
  }

  const client = getSupabaseClient();
  const bucket = getBucketName();

  // Ensure private bucket exists
  const { data: buckets, error: listErr } = await client.storage.listBuckets();
  if (listErr) {
    throw new Error(`Supabase Storage bucket verification failed: ${listErr.message}`);
  }
  if (buckets && !buckets.some((b) => b.name === bucket)) {
    const { error: createErr } = await client.storage.createBucket(bucket, { public: false });
    if (createErr) {
      throw new Error(`Failed to create private Supabase Storage bucket "${bucket}": ${createErr.message}`);
    }
  }

  const objectPath = `${params.workspaceId}/${params.projectId}/${params.fileId}/source.zip`;
  const fileBuffer = fs.readFileSync(params.zipFilePath);
  const { error } = await client.storage.from(bucket).upload(objectPath, fileBuffer, {
    contentType: 'application/zip',
    upsert: true,
  });

  if (error) {
    throw new Error(`Supabase Storage upload failed: ${error.message}`);
  }

  return { backend: 'supabase', objectPath };
}

export async function downloadZipFromSupabaseStorage(objectPath: string): Promise<Buffer> {
  const client = getSupabaseClient();
  const bucket = getBucketName();
  const { data, error } = await client.storage.from(bucket).download(objectPath);
  if (error || !data) {
    throw new Error(`Supabase Storage download failed: ${error?.message || 'empty payload'}`);
  }
  const ab = await data.arrayBuffer();
  return Buffer.from(ab);
}

export async function deleteProjectFolderFromSupabaseStorage(
  workspaceId: string,
  projectId: string
): Promise<void> {
  if (!isSupabaseStorageConfigured()) return;
  try {
    const client = getSupabaseClient();
    const bucket = getBucketName();
    const prefix = `${workspaceId}/${projectId}`;
    const { data: folders } = await client.storage.from(bucket).list(prefix, { limit: 100 });
    if (!folders?.length) return;
    const paths = folders.map((f) => `${prefix}/${f.name}/source.zip`);
    await client.storage.from(bucket).remove(paths);
  } catch {
    // non-fatal cleanup
  }
}
