import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import type { Server } from 'node:http';
import express from 'express';

// Use isolated temporary SQLite fallback database for tests (when SUPABASE_DB_URL is not configured)
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'stp-test-'));
process.env.STP_DB_PATH = path.join(tempDir, 'stp-test.db');
process.env.NODE_ENV = 'production';
process.env.STP_ALLOW_LOCAL_FALLBACK = 'true';

import { createStpServer } from '../server.ts';
import { assertPersistenceConfiguration, buildPgPoolConfig, closeDb, getDb } from '../src/server/db/database.ts';
import {
  aikidoAdapter,
  aquilaxAdapter,
  batchGitGuardianDocuments,
  beaglesecurityAdapter,
  gitguardianAdapter,
  normalizeAquilaxFinding,
  normalizeProbelyFinding,
  resolveSafeHttpsBase,
  probelyAdapter,
} from '../src/server/providers/activeScanAdapters.ts';
import { ALL_PROVIDER_ADAPTERS } from '../src/server/providers/registry.ts';
import { collectDependencies } from '../src/server/providers/httpUtils.ts';
import { epssAdapter, kevAdapter, osvAdapter } from '../src/server/providers/intelligenceAdapters.ts';
import { githubAdapter } from '../src/server/providers/retrievalAdapters.ts';
import { decryptSecret, encryptSecret, redactSensitiveText } from '../src/server/security/crypto.ts';
import { isBlockedIp, validateSafeRemoteTarget } from '../src/server/security/ssrf.ts';
import {
  clearWorkspaceAssessmentPhases,
  resolveAssessmentScannerStatusLabel,
  resolveConnectionStatusLabel,
  setProviderExecutionPhase,
} from '../src/server/services/providerLifecycleState.ts';
import { sanitizeArchiveEntryPath, validateAndExtractZip } from '../src/server/services/uploadService.ts';
import { getResumableUploadEndpoint } from '../src/server/services/supabaseStorageService.ts';
import { rateLimit } from '../src/server/security/rateLimit.ts';

let server: Server;
let baseUrl = '';

function buildTestZip(outPath: string, entries: Array<{ name: string; content: string; mode?: number }>): void {
  const pyScript = `
import json, sys, zipfile
out_path = sys.argv[1]
entries = json.loads(sys.argv[2])
with zipfile.ZipFile(out_path, 'w', zipfile.ZIP_DEFLATED) as zf:
    for item in entries:
        zi = zipfile.ZipInfo(item['name'])
        if 'mode' in item and item['mode'] is not None:
            zi.create_system = 3
            zi.external_attr = (item['mode'] << 16)
        zf.writestr(zi, item['content'])
`;
  execFileSync('python3', ['-c', pyScript, outPath, JSON.stringify(entries)], { shell: false });
}

before(async () => {
  const app = await createStpServer();
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address() as { port: number };
      baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;
      resolve();
    });
  });
});

after(async () => {
  if (server) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  await closeDb();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

async function apiJson(route: string, options: { method?: string; token?: string; body?: unknown } = {}) {
  const headers: Record<string, string> = {};
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text);
  } catch {
    // non-json response
  }
  return { status: res.status, json, text, headers: res.headers };
}

async function uploadZip(route: string, token: string, zipPath: string, filename = 'source.zip') {
  const buf = fs.readFileSync(zipPath);
  const form = new FormData();
  form.append('archive', new Blob([buf], { type: 'application/zip' }), filename);
  const res = await fetch(`${baseUrl}${route}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: form,
  });
  const json = (await res.json()) as Record<string, unknown>;
  return { status: res.status, json };
}

describe('STP API-Only Architecture & End-to-End Security Tests', () => {
  it('uses exact npm versions from package lockfiles instead of guessing from semver ranges', () => {
    const lockDir = path.join(tempDir, 'npm-lock-project');
    fs.mkdirSync(lockDir, { recursive: true });
    fs.writeFileSync(
      path.join(lockDir, 'package.json'),
      JSON.stringify({ dependencies: { react: '^18.2.0', lodash: '4.17.21', oldRange: '1.2' } })
    );
    fs.writeFileSync(
      path.join(lockDir, 'package-lock.json'),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { name: 'portfolio' },
          'node_modules/react': { version: '18.3.1' },
          'node_modules/@scope/widget': { version: '2.4.0' },
        },
      })
    );

    const dependencies = collectDependencies(lockDir);
    assert.ok(dependencies.some((dep) => dep.name === 'react' && dep.version === '18.3.1'));
    assert.ok(dependencies.some((dep) => dep.name === '@scope/widget' && dep.version === '2.4.0'));
    assert.ok(dependencies.some((dep) => dep.name === 'lodash' && dep.version === '4.17.21'));
    assert.ok(!dependencies.some((dep) => dep.name === 'react' && dep.version === '18.2.0'));
    assert.ok(!dependencies.some((dep) => dep.name === 'oldRange'));
  });

  it('reads exact npm dependency versions from Bun lockfile v2, including JSONC trailing commas', () => {
    const bunDir = path.join(tempDir, 'bun-lock-v2');
    fs.mkdirSync(bunDir, { recursive: true });
    fs.writeFileSync(
      path.join(bunDir, 'package.json'),
      JSON.stringify({ dependencies: { react: '^19.0.0', express: '^4.21.0' } })
    );
    fs.writeFileSync(
      path.join(bunDir, 'bun.lock'),
      [
        '{',
        '  // Bun v2 lockfile fixture',
        '  "lockfileVersion": 2,',
        '  "workspaces": { "": { "dependencies": { "react": "^19.0.0" }, }, },',
        '  "packages": {',
        '    "react": ["react@19.0.1", "", {}, "sha512-example"],',
        '    "express": ["express@4.21.2", "", {}, "sha512-example"],',
        '    "@scope/widget": ["@scope/widget@2.4.0", "", {}, "sha512-example"],',
        '    "invalid-range": ["invalid-range@^1.2.3", "", {}, "sha512-example"],',
        '  },',
        '}',
      ].join('\n')
    );

    const dependencies = collectDependencies(bunDir);
    assert.ok(dependencies.some((dep) => dep.name === 'react' && dep.version === '19.0.1' && dep.manifestFile === 'bun.lock'));
    assert.ok(dependencies.some((dep) => dep.name === 'express' && dep.version === '4.21.2'));
    assert.ok(dependencies.some((dep) => dep.name === '@scope/widget' && dep.version === '2.4.0'));
    assert.ok(!dependencies.some((dep) => dep.name === 'react' && dep.version === '19.0.0'));
    assert.ok(!dependencies.some((dep) => dep.name === 'invalid-range'));
  });

  it('detects pinned versions from the repository Bun lockfile', () => {
    const dependencies = collectDependencies(process.cwd());
    assert.ok(dependencies.some((dep) => dep.name === 'react' && dep.version === '19.3.1' && dep.manifestFile === 'bun.lock'));
    assert.ok(dependencies.some((dep) => dep.name === 'vite' && dep.version === '8.4.2' && dep.manifestFile === 'bun.lock'));
  });

  it('reads Bun lockfile v1 package tuple arrays', () => {
    const bunDir = path.join(tempDir, 'bun-lock-v1');
    fs.mkdirSync(bunDir, { recursive: true });
    fs.writeFileSync(
      path.join(bunDir, 'bun.lock'),
      JSON.stringify({
        lockfileVersion: 1,
        packages: [
          ['lodash@4.17.21', '', {}, 'sha512-example'],
          ['@scope/tool@1.2.3', '', {}, 'sha512-example'],
        ],
      })
    );

    const dependencies = collectDependencies(bunDir);
    assert.ok(dependencies.some((dep) => dep.name === 'lodash' && dep.version === '4.17.21'));
    assert.ok(dependencies.some((dep) => dep.name === '@scope/tool' && dep.version === '1.2.3'));
  });

  it('reads npm lockfile v1 nested dependencies and v2 scoped package records', () => {
    const v1Dir = path.join(tempDir, 'npm-lock-v1');
    fs.mkdirSync(v1Dir, { recursive: true });
    fs.writeFileSync(
      path.join(v1Dir, 'npm-shrinkwrap.json'),
      JSON.stringify({
        lockfileVersion: 1,
        dependencies: {
          parent: { version: '1.0.0', dependencies: { nested: { version: '2.1.0' } } },
          secondParent: { version: '3.0.0', dependencies: { nested: { version: '2.1.0' } } },
        },
      })
    );
    const v1Deps = collectDependencies(v1Dir);
    assert.ok(v1Deps.some((dep) => dep.name === 'parent' && dep.version === '1.0.0'));
    assert.ok(v1Deps.some((dep) => dep.name === 'nested' && dep.version === '2.1.0'));
    assert.equal(v1Deps.filter((dep) => dep.name === 'nested' && dep.version === '2.1.0').length, 1);

    const v2Dir = path.join(tempDir, 'npm-lock-v2');
    fs.mkdirSync(v2Dir, { recursive: true });
    fs.writeFileSync(
      path.join(v2Dir, 'package-lock.json'),
      JSON.stringify({
        lockfileVersion: 2,
        packages: {
          '': { name: 'portfolio' },
          'node_modules/parent': { version: '1.2.3' },
          'node_modules/parent/node_modules/nested': { version: '4.5.6' },
          'node_modules/@scope/widget': { version: '7.8.9' },
        },
        dependencies: {
          parent: { version: '1.2.3', dependencies: { nested: { version: '4.5.6' } } },
        },
      })
    );
    const v2Deps = collectDependencies(v2Dir);
    assert.ok(v2Deps.some((dep) => dep.name === 'parent' && dep.version === '1.2.3'));
    assert.ok(v2Deps.some((dep) => dep.name === 'nested' && dep.version === '4.5.6'));
    assert.ok(v2Deps.some((dep) => dep.name === '@scope/widget' && dep.version === '7.8.9'));
    assert.equal(v2Deps.filter((dep) => dep.name === 'parent' && dep.version === '1.2.3').length, 1);
  });

  it('ignores malformed npm lockfiles while retaining exact manifest dependencies', () => {
    const malformedDir = path.join(tempDir, 'npm-lock-malformed');
    fs.mkdirSync(malformedDir, { recursive: true });
    fs.writeFileSync(
      path.join(malformedDir, 'package.json'),
      JSON.stringify({ dependencies: { lodash: '4.17.21', ranged: '^1.2.3' } })
    );
    fs.writeFileSync(path.join(malformedDir, 'package-lock.json'), '{ invalid json');
    const deps = collectDependencies(malformedDir);
    assert.ok(deps.some((dep) => dep.name === 'lodash' && dep.version === '4.17.21'));
    assert.ok(!deps.some((dep) => dep.name === 'ranged'));
  });

  it('uses the signed Supabase TUS endpoint for presigned ZIP uploads', () => {
    assert.equal(
      getResumableUploadEndpoint('https://adynnqlcturjfdddfitq.supabase.co'),
      'https://adynnqlcturjfdddfitq.storage.supabase.co/storage/v1/upload/resumable/sign'
    );
  });

  let tokenA = '';
  let tokenB = '';
  let projectAId = '';
  let assessment1Id = '';
  let assessment2Id = '';
  let firstFindingId = '';

  it('reports API-only runtime status accurately on /health', async () => {
    const res = await apiJson('/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ok');
    const runtime = res.json.runtimeStatus as {
      architecture: string;
      databaseMode: string;
      storageMode: string;
      supabaseDbConfigured: boolean;
      supabaseStorageConfigured: boolean;
    };
    assert.equal(runtime.architecture, 'api_only');
    assert.ok(runtime.databaseMode === 'local_sqlite_unconfigured' || runtime.databaseMode === 'supabase_postgres');
    assert.ok(runtime.storageMode === 'local_temp_unconfigured' || runtime.storageMode === 'supabase_storage');
  });

  it('applies browser security headers and shares rate limits across separate app instances', async () => {
    const health = await apiJson('/health');
    const csp = health.headers.get('content-security-policy') || '';
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');

    const vercelConfig = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'vercel.json'), 'utf8')) as {
      functions: { 'api/index.ts': { maxDuration: number } };
      headers: Array<{ headers: Array<{ key: string; value: string }> }>;
    };
    assert.equal(vercelConfig.functions['api/index.ts'].maxDuration, 300);
    const staticHeaders = vercelConfig.headers[0].headers;
    assert.ok(staticHeaders.some((header) => header.key === 'Content-Security-Policy' && /frame-ancestors 'none'/.test(header.value)));
    assert.ok(staticHeaders.some((header) => header.key === 'X-Frame-Options' && header.value === 'DENY'));

    const appA = express();
    const appB = express();
    appA.get('/limited', rateLimit({ windowMs: 60_000, max: 2, keyPrefix: 'shared-instance-test' }), (_req, res) => res.send('ok'));
    appB.get('/limited', rateLimit({ windowMs: 60_000, max: 2, keyPrefix: 'shared-instance-test' }), (_req, res) => res.send('ok'));

    const listen = (app: express.Express) =>
      new Promise<Server>((resolve) => {
        const instance = app.listen(0, '127.0.0.1', () => resolve(instance));
      });
    const instanceA = await listen(appA);
    const instanceB = await listen(appB);
    const urlA = `http://127.0.0.1:${(instanceA.address() as { port: number }).port}/limited`;
    const urlB = `http://127.0.0.1:${(instanceB.address() as { port: number }).port}/limited`;

    try {
      assert.equal((await fetch(urlA)).status, 200);
      assert.equal((await fetch(urlA)).status, 200);
      const blocked = await fetch(urlB);
      assert.equal(blocked.status, 429);
      assert.ok(Number(blocked.headers.get('retry-after')) > 0);
      const stored = await getDb().all<{ bucket_key: string; request_count: number }>(
        'SELECT bucket_key, request_count FROM rate_limit_buckets WHERE bucket_key LIKE ?',
        'shared-instance-test:%'
      );
      assert.equal(stored.length, 1);
      assert.equal(Number(stored[0].request_count), 3);
    } finally {
      await Promise.all([
        new Promise<void>((resolve) => instanceA.close(() => resolve())),
        new Promise<void>((resolve) => instanceB.close(() => resolve())),
      ]);
    }
  });

  it('registers users, rejects duplicate email, logs in, and disables guest workspace creation', async () => {
    const reg = await apiJson('/auth/register', {
      method: 'POST',
      body: { email: 'alice@stp.local', name: 'Alice Security', password: 'StrongPassword!123', workspaceName: 'Alice Lab' },
    });
    assert.equal(reg.status, 201);
    assert.ok(reg.json.token);
    tokenA = String(reg.json.token);

    const dup = await apiJson('/auth/register', {
      method: 'POST',
      body: { email: 'alice@stp.local', name: 'Alice Clone', password: 'StrongPassword!123' },
    });
    assert.equal(dup.status, 400);

    const badLogin = await apiJson('/auth/login', {
      method: 'POST',
      body: { email: 'alice@stp.local', password: 'WrongPassword' },
    });
    assert.equal(badLogin.status, 401);

    const secondUser = await apiJson('/auth/register', {
      method: 'POST',
      body: { email: 'bob@stp.local', name: 'Bob Analyst', password: 'StrongPassword!123' },
    });
    assert.equal(secondUser.status, 201);
    assert.ok(secondUser.json.token);
    tokenB = String(secondUser.json.token);

    const guestEndpoint = await apiJson('/auth/guest', { method: 'POST' });
    assert.equal(guestEndpoint.status, 404);
  });

  it('enforces workspace isolation across projects, uploads, findings, and reports', async () => {
    const unauth = await apiJson('/projects');
    assert.equal(unauth.status, 401);

    const created = await apiJson('/projects', {
      method: 'POST',
      token: tokenA,
      body: {
        name: 'Core Auth Service',
        description: 'Node and Python API',
        projectType: 'Source Code',
        allowedTargets: ['api.example.com'],
      },
    });
    assert.equal(created.status, 201);
    projectAId = (created.json.project as { id: string }).id;

    const uploadIntent = await apiJson(`/uploads/projects/${projectAId}/zip/sign`, {
      method: 'POST',
      token: tokenA,
      body: { originalFilename: 'source.zip' },
    });
    assert.equal(uploadIntent.status, 200);
    assert.equal(uploadIntent.json.mode, 'server');

    const invalidUploadName = await apiJson(`/uploads/projects/${projectAId}/zip/sign`, {
      method: 'POST',
      token: tokenA,
      body: { originalFilename: 'not-a-zip.txt' },
    });
    assert.equal(invalidUploadName.status, 400);

    const invalidCompletion = await apiJson(`/uploads/projects/${projectAId}/zip/complete`, {
      method: 'POST',
      token: tokenA,
      body: { fileId: 'missing-upload-session' },
    });
    assert.equal(invalidCompletion.status, 404);

    const migrations = await getDb().all<{ version: number }>('SELECT version FROM schema_migrations ORDER BY version');
    assert.deepEqual(migrations.map((row) => Number(row.version)), [1, 2, 3, 4]);

    // Guest User B must NOT access User A's project
    const crossRead = await apiJson(`/projects/${projectAId}`, { token: tokenB });
    assert.equal(crossRead.status, 404);

    const listB = await apiJson('/projects', { token: tokenB });
    assert.equal((listB.json.items as unknown[]).length, 0);
  });

  it('rejects unsafe ZIP archives (path traversal, absolute paths, symlinks, malformed)', async () => {
    const base = path.join(tempDir, 'extract-test');
    assert.throws(() => sanitizeArchiveEntryPath('../etc/passwd', base), /path traversal/i);
    assert.throws(() => sanitizeArchiveEntryPath('/etc/shadow', base), /absolute path/i);
    assert.throws(() => sanitizeArchiveEntryPath('C:\\windows\\win.ini', base), /absolute path/i);

    const traversalZip = path.join(tempDir, 'traversal.zip');
    buildTestZip(traversalZip, [{ name: '../../evil.txt', content: 'pwn' }]);
    const res1 = await uploadZip(`/uploads/projects/${projectAId}/zip`, tokenA, traversalZip, 'traversal.zip');
    assert.equal(res1.status, 400);

    const symlinkZip = path.join(tempDir, 'symlink.zip');
    buildTestZip(symlinkZip, [{ name: 'link.txt', content: '/etc/passwd', mode: 0o120777 }]);
    const res2 = await uploadZip(`/uploads/projects/${projectAId}/zip`, tokenA, symlinkZip, 'symlink.zip');
    assert.equal(res2.status, 400);

    const badZip = path.join(tempDir, 'malformed.zip');
    fs.writeFileSync(badZip, 'not a real zip file');
    const res3 = await uploadZip(`/uploads/projects/${projectAId}/zip`, tokenA, badZip, 'malformed.zip');
    assert.equal(res3.status, 400);
  });

  it('does not enforce the removed 250 MB upload or 512 MB extraction caps', async () => {
    const previousUploadLimit = process.env.STP_MAX_UPLOAD_MB;
    const previousExtractLimit = process.env.STP_MAX_EXTRACT_MB;
    process.env.STP_MAX_UPLOAD_MB = '1';
    process.env.STP_MAX_EXTRACT_MB = '1';

    try {
      const zipPath = path.join(tempDir, 'over-old-limit.zip');
      const sourcePath = path.join(tempDir, 'large-random-source.txt');
      const extractPath = path.join(tempDir, 'over-old-limit-extracted');
      fs.writeFileSync(sourcePath, randomBytes(2 * 1024 * 1024).toString('base64'));
      const zipScript = `
import sys, zipfile
zip_path, source_path = sys.argv[1:3]
with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
    zf.write(source_path, arcname='large-random-source.txt')
`;
      execFileSync('python3', ['-c', zipScript, zipPath, sourcePath], { shell: false });

      const archiveBytes = fs.statSync(zipPath).size;
      assert.ok(archiveBytes > 1024 * 1024, 'test archive must exceed the old 1 MB upload cap');
      const result = await validateAndExtractZip(zipPath, extractPath);
      assert.ok(result.extractedBytes > 1024 * 1024, 'extracted content must exceed the old 1 MB extraction cap');
    } finally {
      if (previousUploadLimit === undefined) delete process.env.STP_MAX_UPLOAD_MB;
      else process.env.STP_MAX_UPLOAD_MB = previousUploadLimit;
      if (previousExtractLimit === undefined) delete process.env.STP_MAX_EXTRACT_MB;
      else process.env.STP_MAX_EXTRACT_MB = previousExtractLimit;
    }
  });

  it('exposes all 13 official API providers, omits all removed local/CLI engines, and labels capability modes accurately', async () => {
    const res = await apiJson('/scanners?refresh=true', { token: tokenA });
    assert.equal(res.status, 200);
    const providers = res.json.items as Array<{
      id: string;
      status: string;
      capabilityMode: string;
      binaryName: string | null;
    }>;

    assert.equal(providers.length, 13, 'Expected 13 official API providers');

    const removedIds = [
      'stp-sast',
      'stp-secrets',
      'stp-iac',
      'stp-tls',
      'semgrep-cli',
      'trivy-cli',
      'gitleaks-cli',
      'bandit-cli',
      'nuclei',
    ];
    for (const oldId of removedIds) {
      assert.equal(providers.find((p) => p.id === oldId), undefined, `Obsolete local/CLI engine ${oldId} must be removed`);
    }

    const expectedActive = ['aquilax', 'gitguardian', 'aikido', 'probely', 'beaglesecurity'];
    const expectedRetrieval = ['snyk', 'semgrep', 'sonarcloud', 'stackhawk', 'github'];
    const expectedIntel = ['osv', 'epss', 'kev'];

    for (const id of expectedActive) {
      const p = providers.find((item) => item.id === id);
      assert.ok(p, `Missing active scan provider ${id}`);
      assert.equal(p.capabilityMode, 'active_scan');
      assert.equal(p.status, 'Not configured');
      assert.equal(p.binaryName, null);
    }

    for (const id of expectedRetrieval) {
      const p = providers.find((item) => item.id === id);
      assert.ok(p, `Missing retrieval provider ${id}`);
      assert.equal(p.capabilityMode, 'finding_retrieval');
      assert.equal(p.status, 'Not configured');
      assert.equal(p.binaryName, null);
    }

    for (const id of expectedIntel) {
      const p = providers.find((item) => item.id === id);
      assert.ok(p, `Missing intelligence feed ${id}`);
      assert.equal(p.capabilityMode, 'vuln_intelligence');
      assert.equal(p.status, 'Connected');
    }

    const intRes = await apiJson('/integrations', { token: tokenA });
    assert.equal(intRes.status, 200);
    const integrations = intRes.json.items as Array<{ provider: string; capabilityMode: string; status: string }>;
    assert.equal(integrations.length, 10, 'Expected 10 authenticated provider integrations');
  });

  it('refuses silent local storage fallback in production unless STP_ALLOW_LOCAL_FALLBACK=true', () => {
    const prevAllow = process.env.STP_ALLOW_LOCAL_FALLBACK;
    const prevDb = process.env.SUPABASE_DB_URL;
    const prevUrl = process.env.SUPABASE_URL;
    const prevKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

    try {
      delete process.env.STP_ALLOW_LOCAL_FALLBACK;
      delete process.env.SUPABASE_DB_URL;
      delete process.env.SUPABASE_URL;
      delete process.env.SUPABASE_SERVICE_ROLE_KEY;
      assert.throws(() => assertPersistenceConfiguration(), /Production mode refuses to fall back/i);
    } finally {
      if (prevAllow !== undefined) process.env.STP_ALLOW_LOCAL_FALLBACK = prevAllow;
      if (prevDb !== undefined) process.env.SUPABASE_DB_URL = prevDb;
      if (prevUrl !== undefined) process.env.SUPABASE_URL = prevUrl;
      if (prevKey !== undefined) process.env.SUPABASE_SERVICE_ROLE_KEY = prevKey;
    }
  });

  it('validates provider tokens against all 10 live APIs and rejects invalid credentials honestly', async () => {
    const res = await apiJson('/integrations/github/connect', {
      method: 'POST',
      token: tokenA,
      body: {
        token: 'ghp_invalid_dummy_token_for_negative_check',
        config: {
          repoOwner: 'octocat',
          repoName: 'Hello-World',
        },
      },
    });
    assert.equal(res.status, 200);
    const integration = res.json.integration as { status: string; hasCredentials: boolean; errorMessage: string | null };
    assert.equal(integration.status, 'Authentication failed');
    assert.equal(integration.hasCredentials, false);
    assert.ok(integration.errorMessage);

    // Live HTTPS check across all 10 credentialed provider adapters (must fail closed, never 404/405/Connected)
    const tokenAdapters = ALL_PROVIDER_ADAPTERS.filter((a) => a.requiresToken);
    assert.equal(tokenAdapters.length, 10);

    const probeResults = await Promise.all(
      tokenAdapters.map(async (adapter) => {
        const cfg =
          adapter.id === 'beaglesecurity'
            ? { applicationToken: 'invalid_probe_app' }
            : adapter.id === 'github'
            ? { repoOwner: 'octocat', repoName: 'Hello-World' }
            : {};
        const result = await adapter.validateConnection('invalid_probe_token', cfg);
        return { id: adapter.id, result };
      })
    );

    for (const { id, result } of probeResults) {
      assert.equal(result.valid, false, `${id} must reject invalid probe token`);
      assert.notEqual(result.status, 'Connected', `${id} must never report Connected for invalid token`);
      assert.ok(
        result.status === 'Authentication failed' || result.status === 'Insufficient permissions',
        `${id} expected auth/permission rejection status, got "${result.status}" (${result.message})`
      );
      assert.ok(!result.message.includes('HTTP 404') && !result.message.includes('HTTP 405'), `${id} endpoint returned wrong route/method: ${result.message}`);
    }
  });

  it('enforces free-only provider policy server-side without saving paid-tier credentials', async () => {
    const previousMode = process.env.STP_FREE_ONLY_MODE;
    process.env.STP_FREE_ONLY_MODE = 'true';
    try {
      const integrations = await apiJson('/integrations', { token: tokenA });
      assert.equal(integrations.status, 200);
      const items = integrations.json.items as Array<{ provider: string; status: string; statusLabel?: string; errorMessage?: string | null; hasCredentials?: boolean }>;
      for (const provider of ['aikido', 'beaglesecurity', 'semgrep', 'stackhawk']) {
        const item = items.find((entry) => entry.provider === provider);
        assert.ok(item, `Expected ${provider} integration to remain visible`);
        assert.equal(item.status, 'Plan restricted');
        assert.equal(item.statusLabel, 'Plan restricted');
        assert.match(item.errorMessage || '', /free-only policy/i);
      }

      const blockedConnect = await apiJson('/integrations/aikido/connect', {
        method: 'POST',
        token: tokenA,
        body: { token: 'must-not-be-stored', config: {} },
      });
      assert.equal(blockedConnect.status, 400);
      assert.match(JSON.stringify(blockedConnect.json), /free-only policy/i);

      const blockedSync = await apiJson('/integrations/semgrep/sync', {
        method: 'POST',
        token: tokenA,
        body: { projectId: projectAId },
      });
      assert.equal(blockedSync.status, 400);
      assert.match(JSON.stringify(blockedSync.json), /free-only policy/i);

      const blockedConfig = await apiJson('/scanners/aikido/config', {
        method: 'PUT',
        token: tokenA,
        body: { configuration: { domainId: 'should-not-be-saved' } },
      });
      assert.equal(blockedConfig.status, 400);
      assert.match(JSON.stringify(blockedConfig.json), /free-only policy/i);

      for (const provider of ['aquilax', 'gitguardian', 'probely', 'snyk', 'sonarcloud', 'github']) {
        const freeProvider = items.find((entry) => entry.provider === provider);
        assert.ok(freeProvider, `Expected free-tier ${provider} integration to remain visible`);
        assert.notEqual(freeProvider.status, 'Plan restricted');
      }
      const connectable = items.find((entry) => entry.provider === 'github');
      assert.equal(connectable?.hasCredentials, false);

      const blockedAssessment = await apiJson('/assessments', {
        method: 'POST',
        token: tokenA,
        body: {
          projectId: projectAId,
          name: 'Free-only policy check',
          categories: ['SAST'],
          scannerIds: ['aikido'],
          authorizationConfirmed: true,
        },
      });
      assert.equal(blockedAssessment.status, 400);
      assert.match(JSON.stringify(blockedAssessment.json), /free-only policy/i);
    } finally {
      if (previousMode === undefined) delete process.env.STP_FREE_ONLY_MODE;
      else process.env.STP_FREE_ONLY_MODE = previousMode;
    }
  });

  it('marks EPSS, CISA KEV, and OSV as skipped when their required project inputs are absent', async () => {
    const emptySourceDir = fs.mkdtempSync(path.join(tempDir, 'empty-source-'));
    const context = {
      workspaceId: 'ws-test',
      projectId: 'project-test',
      projectName: 'Static Portfolio',
      projectType: 'Web Application' as const,
      repositoryUrl: null,
      repositoryBranch: null,
      targetUrl: null,
      allowedTargets: [],
      extractDir: emptySourceDir,
      zipFilePath: null,
      providerConfig: {},
      assessmentConfig: {},
    };

    try {
      for (const adapter of [epssAdapter, kevAdapter, osvAdapter]) {
        const result = await adapter.execute(context);
        assert.equal(result.findings.length, 0);
        assert.equal(result.warnings.length, 0);
        assert.ok(result.skippedReason, `${adapter.id} should explain why it was skipped`);
      }
    } finally {
      fs.rmSync(emptySourceDir, { recursive: true, force: true });
    }

    assert.equal(resolveAssessmentScannerStatusLabel('completed', null, 'Skipped: no applicable inputs'), 'Skipped');
  });

  it('runs real OSV.dev lookup on uploaded manifests and enriches with FIRST EPSS & CISA KEV', async () => {
    const vulnZip = path.join(tempDir, 'deps-v1.zip');
    buildTestZip(vulnZip, [
      {
        name: 'package.json',
        content: JSON.stringify(
          {
            name: 'stp-test-app',
            version: '1.0.0',
            dependencies: {
              lodash: '4.17.20',
              axios: '0.21.1',
            },
          },
          null,
          2
        ),
      },
    ]);

    const up = await uploadZip(`/uploads/projects/${projectAId}/zip`, tokenA, vulnZip, 'deps-v1.zip');
    assert.equal(up.status, 201);

    // Must require authorization confirmation
    const unconfirmed = await apiJson('/assessments', {
      method: 'POST',
      token: tokenA,
      body: {
        projectId: projectAId,
        name: 'Unauthorized Lookup',
        categories: ['Dependency Vulnerability Analysis'],
        scannerIds: ['osv'],
        authorizationConfirmed: false,
      },
    });
    assert.equal(unconfirmed.status, 400);

    // Must reject running unconfigured credentialed provider
    const unconfiguredScan = await apiJson('/assessments', {
      method: 'POST',
      token: tokenA,
      body: {
        projectId: projectAId,
        name: 'Unconfigured AquilaX Scan',
        categories: ['SAST'],
        scannerIds: ['aquilax'],
        authorizationConfirmed: true,
      },
    });
    assert.equal(unconfiguredScan.status, 400);

    // Run real OSV.dev + EPSS + KEV assessment
    const start = await apiJson('/assessments', {
      method: 'POST',
      token: tokenA,
      body: {
        projectId: projectAId,
        name: 'Baseline OSV + Intelligence Lookup',
        categories: ['Dependency Vulnerability Analysis', 'Vulnerability Intelligence'],
        scannerIds: ['osv', 'epss', 'kev'],
        authorizationConfirmed: true,
        configuration: { cves: ['CVE-2021-44228'] },
      },
    });
    assert.equal(start.status, 202);
    assessment1Id = (start.json.assessment as { id: string }).id;

    let finalStatus = 'queued';
    for (let i = 0; i < 80; i++) {
      await new Promise((r) => setTimeout(r, 250));
      const check = await apiJson(`/assessments/${assessment1Id}`, { token: tokenA });
      finalStatus = (check.json.assessment as { status: string }).status;
      if (finalStatus === 'completed' || finalStatus === 'failed') break;
    }
    assert.equal(finalStatus, 'completed');

    const findingsRes = await apiJson(`/findings?projectId=${projectAId}&limit=100`, { token: tokenA });
    const findings = findingsRes.json.items as Array<{
      id: string;
      title: string;
      scannerId: string;
      cveReference: string | null;
      epssScore: number | null;
      epssPercentile: number | null;
      isKev: boolean;
      kevDueDate: string | null;
    }>;
    assert.ok(findings.length >= 2, `Expected >= 2 real OSV/intelligence findings, got ${findings.length}`);
    firstFindingId = findings[0].id;

    const osvFinding = findings.find((f) => f.scannerId === 'osv');
    assert.ok(osvFinding, 'Expected real OSV.dev dependency finding');

    const kevFinding = findings.find((f) => f.cveReference === 'CVE-2021-44228' && f.isKev);
    assert.ok(kevFinding, 'Expected CVE-2021-44228 CISA KEV finding');
    assert.ok(kevFinding.kevDueDate, 'Expected CISA KEV due date');
    assert.ok(
      typeof kevFinding.epssScore === 'number' && kevFinding.epssScore > 0.5,
      `Expected live FIRST EPSS score > 0.5 for CVE-2021-44228, got ${kevFinding.epssScore}`
    );
  });

  it('updates finding status, adds remediation note, and compares patched vs baseline OSV assessments', async () => {
    const statusUpd = await apiJson('/findings/status', {
      method: 'PATCH',
      token: tokenA,
      body: { findingIds: [firstFindingId], status: 'Confirmed' },
    });
    assert.equal(statusUpd.status, 200);
    assert.equal(statusUpd.json.updatedCount, 1);

    const noteRes = await apiJson(`/findings/${firstFindingId}/notes`, {
      method: 'POST',
      token: tokenA,
      body: { content: 'Confirmed via live OSV.dev and EPSS check; upgrading dependencies.' },
    });
    assert.equal(noteRes.status, 201);

    // Upload patched dependencies (lodash 4.17.21, axios 1.7.9)
    const v2Zip = path.join(tempDir, 'deps-v2.zip');
    buildTestZip(v2Zip, [
      {
        name: 'package.json',
        content: JSON.stringify(
          {
            name: 'stp-test-app',
            version: '1.0.1',
            dependencies: {
              lodash: '4.17.21',
              axios: '1.7.9',
            },
          },
          null,
          2
        ),
      },
    ]);
    const up2 = await uploadZip(`/uploads/projects/${projectAId}/zip`, tokenA, v2Zip, 'deps-v2.zip');
    assert.equal(up2.status, 201);

    const start2 = await apiJson('/assessments', {
      method: 'POST',
      token: tokenA,
      body: {
        projectId: projectAId,
        name: 'Post-Upgrade OSV Lookup',
        categories: ['Dependency Vulnerability Analysis'],
        scannerIds: ['osv'],
        authorizationConfirmed: true,
      },
    });
    assert.equal(start2.status, 202);
    assessment2Id = (start2.json.assessment as { id: string }).id;

    let finalStatus = 'queued';
    for (let i = 0; i < 80; i++) {
      await new Promise((r) => setTimeout(r, 250));
      const check = await apiJson(`/assessments/${assessment2Id}`, { token: tokenA });
      finalStatus = (check.json.assessment as { status: string }).status;
      if (finalStatus === 'completed' || finalStatus === 'failed') break;
    }
    assert.equal(finalStatus, 'completed');

    const cmp = await apiJson(`/assessments/compare?baselineId=${assessment1Id}&currentId=${assessment2Id}`, {
      token: tokenA,
    });
    assert.equal(cmp.status, 200);
    const summary = (cmp.json.comparison as { summary: { fixedCount: number } }).summary;
    assert.ok(summary.fixedCount >= 1, `Expected fixed findings after dependency upgrade, got ${summary.fixedCount}`);
  });

  it('generates reports and exports valid PDF, JSON, Markdown, and CSV files including EPSS/KEV fields', async () => {
    const createRpt = await apiJson('/reports', {
      method: 'POST',
      token: tokenA,
      body: { title: 'Q4 API-Only Security Report', scopeType: 'project', projectId: projectAId },
    });
    assert.equal(createRpt.status, 201);
    const reportId = (createRpt.json.report as { id: string }).id;

    for (const fmt of ['json', 'markdown', 'csv', 'pdf']) {
      const res = await fetch(`${baseUrl}/reports/${reportId}/export?format=${fmt}`, {
        headers: { Authorization: `Bearer ${tokenA}` },
      });
      assert.equal(res.status, 200);
      const buf = Buffer.from(await res.arrayBuffer());
      if (fmt === 'pdf') {
        assert.equal(buf.subarray(0, 5).toString('utf8'), '%PDF-');
      } else if (fmt === 'markdown') {
        const md = buf.toString('utf8');
        assert.ok(md.includes('# Q4 API-Only Security Report'));
        assert.ok(md.includes('CISA KEV'));
      } else if (fmt === 'csv') {
        const csv = buf.toString('utf8');
        assert.ok(csv.includes('ID,Fingerprint,Title'));
        assert.ok(csv.includes('EPSS Score,CISA KEV,KEV Due Date'));
      } else {
        const parsed = JSON.parse(buf.toString('utf8')) as { title: string; findings: unknown[] };
        assert.equal(parsed.title, 'Q4 API-Only Security Report');
        assert.ok(parsed.findings.length > 0);
      }
    }
  });

  it('does not expose demo dataset load or clear endpoints', async () => {
    const loadRes = await apiJson('/workspaces/demo/load', { method: 'POST', token: tokenB });
    assert.equal(loadRes.status, 404);

    const clearRes = await apiJson('/workspaces/demo/clear', { method: 'DELETE', token: tokenB });
    assert.equal(clearRes.status, 404);
  });

  it('blocks custom provider API hosts and DNS-rebinding destinations', () => {
    assert.equal(resolveSafeHttpsBase(undefined, 'https://aquilax.ai'), 'https://aquilax.ai');
    assert.equal(resolveSafeHttpsBase('https://aquilax.ai/', 'https://aquilax.ai'), 'https://aquilax.ai');
    assert.equal(resolveSafeHttpsBase(undefined, 'https://app.aikido.dev'), 'https://app.aikido.dev');
    assert.throws(
      () => resolveSafeHttpsBase('https://127.0.0.1', 'https://aquilax.ai'),
      /official provider endpoint/i
    );
    assert.throws(
      () => resolveSafeHttpsBase('https://aquilax.ai.attacker.example', 'https://aquilax.ai'),
      /official provider endpoint/i
    );
    assert.throws(
      () => resolveSafeHttpsBase('https://aquilax.ai@attacker.example', 'https://aquilax.ai'),
      /official provider endpoint/i
    );
    assert.throws(
      () => resolveSafeHttpsBase('https://aquilax.ai:8443', 'https://aquilax.ai'),
      /official provider endpoint/i
    );
    assert.throws(
      () => resolveSafeHttpsBase('http://aquilax.ai', 'https://aquilax.ai'),
      /HTTPS/i
    );
  });

  it('blocks IPv4-mapped, IPv4-compatible, transition, and reserved IPv6 SSRF ranges', () => {
    assert.equal(isBlockedIp('::ffff:7f00:1'), true);
    assert.equal(isBlockedIp('::ffff:127.0.0.1'), true);
    assert.equal(isBlockedIp('::7f00:1'), true);
    assert.equal(isBlockedIp('2002:7f00:1::1'), true);
    assert.equal(isBlockedIp('2001:db8::1'), true);
    assert.equal(isBlockedIp('::ffff:8.8.8.8'), false);
    assert.equal(isBlockedIp('2001:4860:4860::8888'), false);
  });

  it('enforces SSRF protection, credential encryption, and activity logging', async () => {
    await assert.rejects(() => validateSafeRemoteTarget('http://127.0.0.1:8080', ['127.0.0.1']), /SSRF/i);
    await assert.rejects(() => validateSafeRemoteTarget('http://169.254.169.254/latest', ['169.254.169.254']), /SSRF/i);
    await assert.rejects(() => validateSafeRemoteTarget('https://unlisted.example.com', ['allowed.example.com']), /allowlist/i);

    const secret = ['ghp_', '1234567890', 'abcdefghijklmnop'].join('');
    const enc = encryptSecret(secret);
    assert.notEqual(enc, secret);
    assert.equal(decryptSecret(enc), secret);
    assert.ok(!redactSensitiveText(`token=${secret}`).includes(secret));

    const actRes = await apiJson('/activity', { token: tokenA });
    assert.equal(actRes.status, 200);
    assert.ok((actRes.json.items as unknown[]).length >= 3);
  });

  it('normalizes Probely object evidence/severity 40, AquilaX schema fields, and GitGuardian 2MB multiscan batches safely', () => {
    // 1. Probely object evidence + severity 40 + redaction
    const redactionFixture = ['ghp_', '1234567890', 'abcdefghijklmnop'].join('');
    const probelyFinding = normalizeProbelyFinding(
      {
        id: 'prob-99',
        severity: 40,
        url: 'https://target.example.com/login',
        evidence: { request: 'GET /login', response: `token=${redactionFixture}` },
        definition: { name: 'SQL Injection', desc: 'SQLi test', fix: 'Use parameterized queries', cwe: 89 },
      },
      'tgt-123'
    );
    assert.equal(probelyFinding.severity, 'Critical');
    assert.equal(probelyFinding.cweReference, 'CWE-89');
    assert.ok(!probelyFinding.technicalEvidence.includes(redactionFixture));
    assert.ok(probelyFinding.technicalEvidence.includes('GET /login'));

    // 2. AquilaX schema mapping (finding_id, vulnerability, cwe_id, path)
    const axFinding = normalizeAquilaxFinding(
      {
        finding_id: 'f-404',
        vulnerability: 'Hardcoded JWT Secret',
        cwe_id: 798,
        path: 'src/auth.ts',
        line: '42',
        severity: 'high',
        scanner: 'secret-scanner',
      },
      0,
      'scan-abc',
      'https://github.com/org/repo'
    );
    assert.equal(axFinding.ruleId, 'AX-f-404');
    assert.equal(axFinding.title, 'Hardcoded JWT Secret');
    assert.equal(axFinding.cweReference, 'CWE-798');
    assert.equal(axFinding.affectedComponent, 'src/auth.ts');
    assert.equal(axFinding.lineNumber, 42);
    assert.equal(axFinding.severity, 'High');

    // 3. GitGuardian multiscan batch byte budget & >1MB exclusion
    const bigDoc = { filename: 'bundle.min.js', document: 'a'.repeat(960_000) };
    const med1 = { filename: 'a.ts', document: 'b'.repeat(750_000) };
    const med2 = { filename: 'b.ts', document: 'c'.repeat(750_000) };
    const { batches, skippedFiles } = batchGitGuardianDocuments([bigDoc, med1, med2], 20, 1_400_000);
    assert.deepEqual(skippedFiles, ['bundle.min.js']);
    assert.equal(batches.length, 2, 'Two 750KB docs must split across 2 batches to stay under GitGuardian 2MB limit');
  });

  it('accurately documents free-plan limits, maps all 8 lifecycle statuses, and redacts JWT/Header secrets', () => {
    assert.match(probelyAdapter.pricingQuotaNotes, /5 scan hours\/month/i);
    assert.match(probelyAdapter.pricingQuotaNotes, /full API access/i);
    assert.match(aquilaxAdapter.pricingQuotaNotes, /Secrets, PII, Compliance & Code Quality/i);
    assert.match(aquilaxAdapter.pricingQuotaNotes, /Premium/i);
    assert.match(aquilaxAdapter.pricingQuotaNotes, /Ultimate/i);
    assert.match(gitguardianAdapter.pricingQuotaNotes, /rolling 30-day/i);
    assert.match(githubAdapter.pricingQuotaNotes, /secondary rate limit/i);

    // Verify all 7 lifecycle statuses
    assert.equal(resolveConnectionStatusLabel('Not configured', null), 'Not Connected');
    assert.equal(resolveConnectionStatusLabel('Plan restricted', null), 'Plan restricted');
    assert.equal(resolveConnectionStatusLabel('Connected', null), 'Connected');
    setProviderExecutionPhase('ws1', 'a1', 'probely', 'Scan Submitted');
    assert.equal(resolveAssessmentScannerStatusLabel('running', 'Scan Submitted'), 'Scan Submitted');
    setProviderExecutionPhase('ws1', 'a1', 'probely', 'Running');
    assert.equal(resolveAssessmentScannerStatusLabel('running', 'Running'), 'Running');
    assert.equal(resolveAssessmentScannerStatusLabel('completed', null), 'Completed');
    assert.equal(resolveAssessmentScannerStatusLabel('partially_completed', null), 'Completed with Errors');
    assert.equal(resolveAssessmentScannerStatusLabel('failed', null), 'Failed');
    clearWorkspaceAssessmentPhases('ws1', 'a1');

    // Secret & header token redaction
    const leaked = redactSensitiveText(
      'Authorization: JWT eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.signature123 X-AX-KEY: ax_secret_val_999 ggat_abcdef1234567890'
    );
    assert.ok(!leaked.includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'));
    assert.ok(!leaked.includes('ax_secret_val_999'));
    assert.ok(!leaked.includes('ggat_abcdef1234567890'));
  });

  it('handles HTTP error paths cleanly (401 auth, 402/403 plan/perm, 429 rate-limit, GitHub secondary limit, timeout, remote failure)', async () => {
    const origFetch = globalThis.fetch;
    try {
      // 1. AquilaX Free-plan DAST URL rejection (HTTP 402 plan_required)
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ error: 'plan_required', message: 'Ultimate plan needed' }), {
          status: 402,
          headers: { 'Content-Type': 'application/json' },
        })) as typeof fetch;

      await assert.rejects(
        () =>
          aquilaxAdapter.execute({
            workspaceId: 'w1',
            projectId: 'p1',
            projectName: 'Web App',
            projectType: 'Web Application',
            repositoryUrl: null,
            repositoryBranch: null,
            targetUrl: 'https://example.com',
            allowedTargets: ['example.com'],
            extractDir: null,
            zipFilePath: null,
            token: 'ax_tok',
            providerConfig: { organization: 'org1', groupId: 'grp1' },
            assessmentConfig: {},
          }),
        /Ultimate plan/i
      );

      // 2. GitHub secondary rate-limit on HTTP 403 + Retry-After
      globalThis.fetch = (async (input) => {
        const url = String(input);
        if (url.endsWith('/user')) {
          return new Response(JSON.stringify({ login: 'tester' }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
        if (url.includes('/repos/octocat/Hello-World') && !url.includes('/alerts')) {
          return new Response(JSON.stringify({ private: false }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
        return new Response(JSON.stringify({ message: 'You have exceeded a secondary rate limit' }), {
          status: 403,
          headers: { 'Retry-After': '60', 'Content-Type': 'application/json' },
        });
      }) as typeof fetch;

      const ghRate = await githubAdapter.validateConnection('ghp_test', { repoOwner: 'octocat', repoName: 'Hello-World' });
      assert.equal(ghRate.valid, false);
      assert.equal(ghRate.status, 'Rate limited');
      assert.match(ghRate.message, /Retry after 60s/i);

      // 3. GitGuardian 429 quota exhaustion
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ detail: 'Quota exceeded' }), {
          status: 429,
          headers: { 'Retry-After': '120' },
        })) as typeof fetch;

      const ggRate = await gitguardianAdapter.validateConnection('gg_tok', {});
      assert.equal(ggRate.status, 'Rate limited');

      // 4. Probely 403 insufficient permissions & remote failure status
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ detail: 'Permission denied' }), { status: 403 })) as typeof fetch;
      await assert.rejects(
        () =>
          probelyAdapter.execute({
            workspaceId: 'w1',
            projectId: 'p1',
            projectName: 'API',
            projectType: 'API',
            repositoryUrl: null,
            repositoryBranch: null,
            targetUrl: 'https://example.com',
            allowedTargets: ['example.com'],
            extractDir: null,
            zipFilePath: null,
            token: 'jwt_tok',
            providerConfig: { targetId: 't1' },
            assessmentConfig: {},
          }),
        /plan or permissions \(HTTP 403\)/i
      );

      // 5. Timeout / AbortError handling
      const abortCtrl = new AbortController();
      abortCtrl.abort();
      await assert.rejects(
        () =>
          gitguardianAdapter.execute({
            workspaceId: 'w1',
            projectId: 'p1',
            projectName: 'App',
            projectType: 'Source Code',
            repositoryUrl: null,
            repositoryBranch: null,
            targetUrl: null,
            allowedTargets: [],
            extractDir: null,
            zipFilePath: null,
            token: 'gg_tok',
            providerConfig: {},
            assessmentConfig: { fetchOnly: true },
            signal: abortCtrl.signal,
          }),
        /aborted|cancelled/i
      );
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('persists projects, assessments, and findings across application restarts', async () => {
    // Shut down current Express server & DB connection, then boot a fresh instance pointing to same STP_DB_PATH
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await closeDb();

    const restartedApp = await createStpServer();
    await new Promise<void>((resolve) => {
      server = restartedApp.listen(0, '127.0.0.1', () => {
        const addr = server.address() as { port: number };
        baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;
        resolve();
      });
    });

    const prjCheck = await apiJson(`/projects/${projectAId}`, { token: tokenA });
    assert.equal(prjCheck.status, 200);
    assert.equal((prjCheck.json.project as { name: string }).name, 'Core Auth Service');

    const asmtCheck = await apiJson(`/assessments/${assessment1Id}`, { token: tokenA });
    assert.equal(asmtCheck.status, 200);
    const persistedAsmt = asmtCheck.json.assessment as { status: string; scanners: Array<{ statusLabel?: string }> };
    assert.equal(persistedAsmt.status, 'completed');
    assert.ok(persistedAsmt.scanners.every((s) => s.statusLabel === 'Completed'));

    const fndCheck = await apiJson(`/findings?projectId=${projectAId}`, { token: tokenA });
    assert.equal(fndCheck.status, 200);
    assert.ok((fndCheck.json.items as unknown[]).length >= 2);
  });

  it('enforces RBAC viewer restrictions, rejects SSRF/javascript project URLs, blocks query-token SSE, guards NaN queries, and locks down CORS', async () => {
    // 1. SSRF & unsafe scheme rejection on project creation/update
    for (const unsafeUrl of [
      'http://127.0.0.1:8080/admin',
      'http://169.254.169.254/latest/meta-data/',
      'http://localhost:3000',
      'javascript:alert(1)',
    ]) {
      const badProj = await apiJson('/projects', {
        method: 'POST',
        token: tokenA,
        body: { name: 'Unsafe Target Test', projectType: 'Web Application', targetUrl: unsafeUrl },
      });
      assert.equal(badProj.status, 400, `Expected 400 rejecting unsafe URL: ${unsafeUrl}`);

      const badPatch = await apiJson(`/projects/${projectAId}`, {
        method: 'PATCH',
        token: tokenA,
        body: { targetUrl: unsafeUrl },
      });
      assert.equal(badPatch.status, 400, `Expected 400 rejecting unsafe PATCH URL: ${unsafeUrl}`);
    }

    // 2. Bearer-only SSE stream (query ?token= must be rejected)
    const sseNoHeader = await fetch(`${baseUrl}/assessments/${assessment1Id}/stream?token=${encodeURIComponent(tokenA)}`);
    assert.equal(sseNoHeader.status, 401);

    const sseCtrl = new AbortController();
    const sseWithHeader = await fetch(`${baseUrl}/assessments/${assessment1Id}/stream`, {
      headers: { Authorization: `Bearer ${tokenA}` },
      signal: sseCtrl.signal,
    });
    assert.equal(sseWithHeader.status, 200);
    assert.match(sseWithHeader.headers.get('content-type') || '', /text\/event-stream/i);
    sseCtrl.abort();

    // 3. NaN pagination query safety & invalid report scope rejection
    const nanFindings = await apiJson('/findings?limit=abc&offset=xyz', { token: tokenA });
    assert.equal(nanFindings.status, 200);
    const nanActivity = await apiJson('/activity?limit=NaN&offset=oops', { token: tokenA });
    assert.equal(nanActivity.status, 200);

    const badReportScope = await apiJson('/reports', {
      method: 'POST',
      token: tokenA,
      body: { title: 'Missing Project Scope', scopeType: 'project' },
    });
    assert.equal(badReportScope.status, 400);

    // 4. Strict origin-aware CORS policy (untrusted origin denied, no wildcard *)
    const evilCors = await fetch(`${baseUrl}/projects`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.attacker.example' },
    });
    assert.equal(evilCors.status, 403);
    assert.equal(evilCors.headers.get('access-control-allow-origin'), null);

    // 5. RBAC role enforcement ('viewer' read allowed, mutations denied 403)
    const viewerReg = await apiJson('/auth/register', {
      method: 'POST',
      body: { email: 'viewer@stp.local', name: 'Viewer Member', password: 'StrongPassword!123', workspaceName: 'Viewer WS' },
    });
    assert.equal(viewerReg.status, 201);
    const viewerToken = String(viewerReg.json.token);
    const viewerWsId = (viewerReg.json.workspace as { id: string }).id;
    const viewerUserId = (viewerReg.json.user as { id: string }).id;

    const db = getDb();
    await db.run(
      `UPDATE workspace_members SET role = 'viewer' WHERE workspace_id = ? AND user_id = ?`,
      viewerWsId,
      viewerUserId
    );

    const viewerRead = await apiJson('/projects', { token: viewerToken });
    assert.equal(viewerRead.status, 200);

    const viewerMutateProj = await apiJson('/projects', {
      method: 'POST',
      token: viewerToken,
      body: { name: 'Forbidden Viewer Project', projectType: 'Source Code' },
    });
    assert.equal(viewerMutateProj.status, 403);

    const viewerConnectInt = await apiJson('/integrations/github/connect', {
      method: 'POST',
      token: viewerToken,
      body: { token: 'ghp_1234', config: { repoOwner: 'octocat', repoName: 'Hello-World' } },
    });
    assert.equal(viewerConnectInt.status, 403);

    const viewerClearHistory = await apiJson('/assessments', {
      method: 'DELETE',
      token: viewerToken,
    });
    assert.equal(viewerClearHistory.status, 403);

    const viewerDeleteAssessment = await apiJson('/assessments/some-assessment', {
      method: 'DELETE',
      token: viewerToken,
    });
    assert.equal(viewerDeleteAssessment.status, 403);
  });

  it('handles Aikido malformed JSON, AquilaX/Probely/Beagle poll failures, serverless scan resumption, and RLS schema checks', async () => {
    // 1. Aikido malformed JSON credential test
    const badAikido = await aikidoAdapter.validateConnection('{bad-json', {});
    assert.equal(badAikido.valid, false);
    assert.match(badAikido.message, /malformed JSON/i);

    const origFetch = globalThis.fetch;
    try {
      // 2. Probely resumeRemoteScanId defers when queued and throws explicitly on 401/403 poll
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ id: 'scan_p1', status: 'queued' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })) as typeof fetch;

      const probelyQueued = await probelyAdapter.execute({
        workspaceId: 'w1',
        projectId: 'p1',
        projectName: 'API',
        projectType: 'API',
        repositoryUrl: null,
        repositoryBranch: null,
        targetUrl: 'https://example.com',
        allowedTargets: ['example.com'],
        extractDir: null,
        zipFilePath: null,
        token: 'jwt_tok',
        providerConfig: { targetId: 't1' },
        assessmentConfig: { resumeRemoteScanId: 'scan_p1' },
      });
      assert.equal(probelyQueued.deferredRemotePoll, true);

      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ detail: 'Token revoked' }), { status: 401 })) as typeof fetch;

      await assert.rejects(
        () =>
          probelyAdapter.execute({
            workspaceId: 'w1',
            projectId: 'p1',
            projectName: 'API',
            projectType: 'API',
            repositoryUrl: null,
            repositoryBranch: null,
            targetUrl: 'https://example.com',
            allowedTargets: ['example.com'],
            extractDir: null,
            zipFilePath: null,
            token: 'jwt_tok',
            providerConfig: { targetId: 't1' },
            assessmentConfig: { resumeRemoteScanId: 'scan_p1' },
          }),
        /HTTP 401/i
      );

      // 3. Beagle Security 401 during resume poll throws explicitly
      globalThis.fetch = (async () => new Response(JSON.stringify({ status: 'NOT_AUTHORIZED' }), { status: 401 })) as typeof fetch;
      await assert.rejects(
        () =>
          beaglesecurityAdapter.execute({
            workspaceId: 'w1',
            projectId: 'p1',
            projectName: 'API',
            projectType: 'API',
            repositoryUrl: null,
            repositoryBranch: null,
            targetUrl: 'https://example.com',
            allowedTargets: ['example.com'],
            extractDir: null,
            zipFilePath: null,
            token: 'beagle_tok',
            providerConfig: { applicationToken: 'app_tok' },
            assessmentConfig: { resumeRemoteScanId: 'res_tok_1' },
          }),
        /HTTP 401/i
      );

      // 4. Serverless dual-mode scan submission & GET poll resumption with AquilaX mock
      process.env.STP_SERVERLESS_EXECUTION = 'true';
      let axRemoteCompleted = false;
      globalThis.fetch = (async (input, init) => {
        const url = String(input);
        if (url.startsWith(baseUrl)) {
          return origFetch(input, init);
        }
        if (url.includes('/api/v2/profile')) {
          return new Response(JSON.stringify({ organizations: [{ id: 'org_svl' }] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/api/v2/organization/org_svl/groups')) {
          return new Response(JSON.stringify({ groups: [{ id: 'grp_svl' }] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/api/v2/scan?') && !url.includes('/status') && !url.includes('/scan/ax_svl_99')) {
          return new Response(JSON.stringify({ scan_id: 'ax_svl_99' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/api/v2/scan/ax_svl_99/status')) {
          return new Response(JSON.stringify({ status: axRemoteCompleted ? 'COMPLETED' : 'RUNNING' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/api/v2/scan/ax_svl_99?')) {
          return new Response(
            JSON.stringify({
              findings: [
                {
                  finding_id: 'ax-f1',
                  vulnerability: 'Serverless Polled Secret Exposure',
                  severity: 'High',
                  path: 'src/config.ts',
                  line: 12,
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify([]), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }) as typeof fetch;

      const axConn = await apiJson('/integrations/aquilax/connect', {
        method: 'POST',
        token: tokenA,
        body: { token: 'ax_valid_mock_tok', config: { organization: 'org_svl', groupId: 'grp_svl' } },
      });
      assert.equal(axConn.status, 200);
      assert.equal((axConn.json.integration as { status: string }).status, 'Connected');

      const svlProj = await apiJson('/projects', {
        method: 'POST',
        token: tokenA,
        body: {
          name: 'Serverless Git Repo',
          projectType: 'Source Code',
          repositoryUrl: 'https://github.com/octocat/Hello-World',
        },
      });
      assert.equal(svlProj.status, 201);
      const svlProjId = (svlProj.json.project as { id: string }).id;

      const svlStart = await apiJson('/assessments', {
        method: 'POST',
        token: tokenA,
        body: {
          projectId: svlProjId,
          name: 'Serverless AquilaX Run',
          categories: ['SAST'],
          scannerIds: ['aquilax'],
          authorizationConfirmed: true,
        },
      });
      assert.equal(svlStart.status, 202);
      const svlAsmt = svlStart.json.assessment as {
        id: string;
        status: string;
        scanners: Array<{ remoteScanId?: string; status: string }>;
      };
      assert.equal(svlAsmt.status, 'running');
      assert.equal(svlAsmt.scanners[0]?.remoteScanId, 'ax_svl_99');

      axRemoteCompleted = true;
      const svlPoll = await apiJson(`/assessments/${svlAsmt.id}`, { token: tokenA });
      assert.equal(svlPoll.status, 200);
      const completedAsmt = svlPoll.json.assessment as {
        status: string;
        summary: { totalFindings: number };
      };
      assert.equal(completedAsmt.status, 'completed');
      assert.equal(completedAsmt.summary.totalFindings, 1);
    } finally {
      delete process.env.STP_SERVERLESS_EXECUTION;
      globalThis.fetch = origFetch;
    }

    // 5. Verify Supabase PostgreSQL schema enables RLS on every application table
    const pgSchema = fs.readFileSync(path.resolve(process.cwd(), 'supabase', 'migrations', '001_stp_schema.sql'), 'utf8');
    const tables = [
      'users',
      'workspaces',
      'workspace_members',
      'sessions',
      'projects',
      'project_files',
      'scanner_registry',
      'scanner_configurations',
      'scanner_connections',
      'assessments',
      'assessment_scanners',
      'assessment_jobs',
      'findings',
      'assessment_findings',
      'finding_events',
      'remediation_notes',
      'integrations',
      'reports',
      'activity_logs',
    ];
    for (const tbl of tables) {
      assert.match(pgSchema, new RegExp(`ALTER TABLE ${tbl} ENABLE ROW LEVEL SECURITY;`, 'i'));
    }
    const rateLimitMigration = fs.readFileSync(
      path.resolve(process.cwd(), 'supabase', 'migrations', '003_shared_database_rate_limits.sql'),
      'utf8'
    );
    assert.match(rateLimitMigration, /ALTER TABLE rate_limit_buckets ENABLE ROW LEVEL SECURITY;/i);
    const uploadMigration = fs.readFileSync(
      path.resolve(process.cwd(), 'supabase', 'migrations', '004_secure_direct_project_uploads.sql'),
      'utf8'
    );
    assert.match(uploadMigration, /ALTER TABLE project_upload_sessions ENABLE ROW LEVEL SECURITY;/i);
  });

  it('soft-deletes assessment history safely, preserves findings and reports, and keeps active scans', async () => {
    const assessmentReport = await apiJson('/reports', {
      method: 'POST',
      token: tokenA,
      body: { title: 'Preserved Assessment Report', scopeType: 'assessment', assessmentIds: [assessment1Id] },
    });
    assert.equal(assessmentReport.status, 201);
    const reportId = (assessmentReport.json.report as { id: string }).id;

    const projectBefore = await apiJson(`/projects/${projectAId}`, { token: tokenA });
    const scanCountBefore = (projectBefore.json.project as { scanCount: number }).scanCount;
    const findingsBefore = await apiJson(`/findings?projectId=${projectAId}&limit=100`, { token: tokenA });
    const findingCountBefore = (findingsBefore.json.items as unknown[]).length;
    assert.ok(findingCountBefore > 0);

    const crossWorkspaceDelete = await apiJson(`/assessments/${assessment1Id}`, {
      method: 'DELETE',
      token: tokenB,
    });
    assert.equal(crossWorkspaceDelete.status, 404);

    const deleted = await apiJson(`/assessments/${assessment1Id}`, {
      method: 'DELETE',
      token: tokenA,
    });
    assert.equal(deleted.status, 200);
    assert.equal(deleted.json.success, true);
    assert.equal(deleted.json.dataRetained, true);

    const hidden = await apiJson(`/assessments/${assessment1Id}`, { token: tokenA });
    assert.equal(hidden.status, 404);
    const listed = await apiJson('/assessments', { token: tokenA });
    assert.ok(!(listed.json.items as Array<{ id: string }>).some((item) => item.id === assessment1Id));

    const findingsAfter = await apiJson(`/findings?projectId=${projectAId}&limit=100`, { token: tokenA });
    assert.equal((findingsAfter.json.items as unknown[]).length, findingCountBefore);

    const reportExport = await fetch(`${baseUrl}/reports/${reportId}/export?format=json`, {
      headers: { Authorization: `Bearer ${tokenA}` },
    });
    assert.equal(reportExport.status, 200);
    const reportJson = (await reportExport.json()) as { title: string; findings: unknown[] };
    assert.equal(reportJson.title, 'Preserved Assessment Report');
    assert.ok(reportJson.findings.length > 0);

    const projectAfterDelete = await apiJson(`/projects/${projectAId}`, { token: tokenA });
    assert.equal(
      (projectAfterDelete.json.project as { scanCount: number }).scanCount,
      scanCountBefore - 1,
      'project scan count should exclude soft-deleted assessment history'
    );

    const owner = await getDb().get<{ owner_id: string; workspace_id: string }>(
      'SELECT owner_id, workspace_id FROM projects WHERE id = ?',
      projectAId
    );
    assert.ok(owner);
    const activeId = 'asmt_history_active_guard';
    await getDb().run(
      `INSERT INTO assessments (
        id, workspace_id, project_id, created_by, name, assessment_type, execution_mode,
        categories_json, target_summary, authorization_confirmed, authorized_by,
        configuration_json, status, progress_percent, is_demo, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 'queued', 0, 0, ?)`,
      activeId,
      owner.workspace_id,
      projectAId,
      owner.owner_id,
      'Queued History Guard',
      'Security Assessment',
      'active_scan',
      '[]',
      'Authorized test fixture',
      'Alice Security',
      '{}',
      new Date().toISOString()
    );

    const activeDelete = await apiJson(`/assessments/${activeId}`, {
      method: 'DELETE',
      token: tokenA,
    });
    assert.equal(activeDelete.status, 400);
    assert.match(String((activeDelete.json.error as { message?: string })?.message || ''), /active|finish/i);

    const cleared = await apiJson('/assessments', { method: 'DELETE', token: tokenA });
    assert.equal(cleared.status, 200);
    assert.equal(cleared.json.success, true);
    assert.equal(cleared.json.activeCount, 1);
    assert.ok(Number(cleared.json.deletedCount) >= 1);

    const remaining = await apiJson('/assessments', { token: tokenA });
    const remainingItems = remaining.json.items as Array<{ id: string; status: string }>;
    assert.deepEqual(remainingItems.map((item) => item.id), [activeId]);
    assert.equal(remainingItems[0].status, 'queued');

    const otherWorkspaceClear = await apiJson('/assessments', {
      method: 'DELETE',
      token: tokenB,
    });
    assert.equal(otherWorkspaceClear.status, 200);
    assert.equal(otherWorkspaceClear.json.deletedCount, 0);
    assert.equal(otherWorkspaceClear.json.activeCount, 0);
  });

  it('parses Supabase PostgreSQL URIs safely with unencoded password characters and rejects placeholder passwords', () => {
    const parsedSpecial = buildPgPoolConfig(
      'postgresql://postgres.projref123:p@ss#word?1/2%20@aws-0-ap-south-1.pooler.supabase.com:6543/postgres?sslmode=require'
    );
    assert.equal(parsedSpecial.user, 'postgres.projref123');
    assert.equal(parsedSpecial.password, 'p@ss#word?1/2 ');
    assert.equal(parsedSpecial.host, 'aws-0-ap-south-1.pooler.supabase.com');
    assert.equal(parsedSpecial.port, 6543);
    assert.equal(parsedSpecial.database, 'postgres');
    const serverlessPool = buildPgPoolConfig(
      'postgresql://postgres.projref123:secret@aws-0-ap-south-1.pooler.supabase.com:6543/postgres?sslmode=require',
      { serverless: true }
    );
    assert.equal(serverlessPool.max, 1);
    assert.equal(serverlessPool.idleTimeoutMillis, 5_000);
    assert.equal(serverlessPool.connectionTimeoutMillis, 5_000);
    const longLivedPool = buildPgPoolConfig(
      'postgresql://postgres:secret@db.projref123.supabase.co:5432/postgres',
      { serverless: false }
    );
    assert.equal(longLivedPool.max, 10);

    assert.throws(
      () => buildPgPoolConfig('postgresql://postgres:[YOUR-PASSWORD]@db.projref123.supabase.co:5432/postgres'),
      /\[YOUR-PASSWORD\] placeholder/i
    );
  });
});

