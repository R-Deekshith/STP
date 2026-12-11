import fs from 'node:fs';
import path from 'node:path';
import type { SeverityLevel } from '../../shared/types.ts';

export async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = 15000,
  externalSignal?: AbortSignal
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error(`Request timed out after ${timeoutMs}ms`)), timeoutMs);
  const onExternalAbort = () => controller.abort(externalSignal?.reason);
  if (externalSignal) {
    if (externalSignal.aborted) {
      clearTimeout(timer);
      throw new Error('Operation cancelled by user.');
    }
    externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

export function formatRateLimitMessage(providerName: string, res: Response): string {
  const retryAfter = res.headers.get('retry-after');
  const reset = res.headers.get('x-ratelimit-reset');
  const remaining = res.headers.get('x-ratelimit-remaining');
  const details: string[] = [];
  if (retryAfter) details.push(`retry after ${retryAfter}s`);
  if (remaining !== null) details.push(`remaining: ${remaining}`);
  if (reset) details.push(`reset: ${reset}`);
  return `${providerName} quota / rate limit exceeded (HTTP 429${details.length ? ` · ${details.join(', ')}` : ''}).`;
}

export function mapSeverity(raw: string | number | undefined | null): SeverityLevel {
  if (typeof raw === 'number') {
    if (raw >= 90) return 'Critical';
    if (raw >= 70) return 'High';
    if (raw >= 40) return 'Medium';
    if (raw >= 15) return 'Low';
    return 'Informational';
  }
  const val = String(raw || '').trim().toLowerCase();
  if (val === 'critical' || val === 'blocker' || val === 'urgent') return 'Critical';
  if (val === 'high' || val === 'error' || val === 'major') return 'High';
  if (val === 'medium' || val === 'moderate' || val === 'warning' || val === 'minor') return 'Medium';
  if (val === 'low' || val === 'note') return 'Low';
  if (val === 'info' || val === 'informational') return 'Informational';
  return 'Medium';
}

export function extractCve(text: string | null | undefined): string | null {
  if (!text) return null;
  const match = /CVE-\d{4}-\d{4,}/i.exec(text);
  return match ? match[0].toUpperCase() : null;
}

export function extractCwe(text: string | null | undefined): string | null {
  if (!text) return null;
  const match = /CWE-\d{1,5}/i.exec(text);
  return match ? match[0].toUpperCase() : null;
}

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.venv', 'venv', '__pycache__', '.next']);
const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.tar', '.gz',
  '.woff', '.woff2', '.ttf', '.eot', '.mp4', '.mp3', '.exe', '.dll', '.so', '.dylib', '.bin',
]);

export interface SourceDocument {
  filename: string;
  document: string;
}

export function collectSourceTextFiles(
  extractDir: string,
  maxFiles = 60,
  maxFileBytes = 512 * 1024
): SourceDocument[] {
  const docs: SourceDocument[] = [];
  if (!fs.existsSync(extractDir)) return docs;

  const stack = [extractDir];
  while (stack.length > 0 && docs.length < maxFiles) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (docs.length >= maxFiles) break;
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext)) continue;

      try {
        const stat = fs.statSync(full);
        if (stat.size === 0 || stat.size > maxFileBytes) continue;
        const buf = fs.readFileSync(full);
        if (buf.includes(0)) continue; // skip binary files with null bytes
        const rel = path.relative(extractDir, full).replace(/\\/g, '/');
        docs.push({ filename: rel, document: buf.toString('utf8') });
      } catch {
        // ignore unreadable file
      }
    }
  }
  return docs;
}

export interface ParsedDependency {
  name: string;
  version: string;
  ecosystem: 'npm' | 'PyPI' | 'Go';
  manifestFile: string;
}

function cleanSemver(raw: string): string | null {
  // Only accept exact versions here. Ranges such as ^1.2.3 or ~1.2.3
  // must be resolved through a lockfile rather than guessed.
  const cleaned = raw.trim();
  return /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(cleaned) ? cleaned : null;
}

function parseBunLockfile(content: string): Record<string, unknown> | null {
  // Bun's text lockfile is JSONC: it may contain comments and trailing commas.
  // Strip those tokens without changing commas or comment markers inside strings.
  let normalized = '';
  let inString = false;
  let escaped = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < content.length; i++) {
    const char = content[i];
    const next = content[i + 1];

    if (inLineComment) {
      if (char === '\n') {
        inLineComment = false;
        normalized += char;
      }
      continue;
    }
    if (inBlockComment) {
      if (char === '*' && next === '/') {
        inBlockComment = false;
        i++;
      } else if (char === '\n') {
        normalized += char;
      }
      continue;
    }
    if (inString) {
      normalized += char;
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') {
      inString = true;
      normalized += char;
    } else if (char === '/' && next === '/') {
      inLineComment = true;
      i++;
    } else if (char === '/' && next === '*') {
      inBlockComment = true;
      i++;
    } else {
      normalized += char;
    }
  }

  let json = '';
  inString = false;
  escaped = false;
  for (let i = 0; i < normalized.length; i++) {
    const char = normalized[i];
    if (inString) {
      json += char;
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') {
      inString = true;
      json += char;
    } else if (char === ',') {
      let nextIndex = i + 1;
      while (nextIndex < normalized.length && /\s/.test(normalized[nextIndex])) nextIndex++;
      if (normalized[nextIndex] !== '}' && normalized[nextIndex] !== ']') json += char;
    } else {
      json += char;
    }
  }

  try {
    const parsed = JSON.parse(json) as Record<string, unknown>;
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function addBunLockDependencies(
  content: string,
  addDependency: (name: string, version: string, ecosystem: 'npm') => void
): void {
  const lock = parseBunLockfile(content);
  if (!lock || !lock.packages || typeof lock.packages !== 'object') return;

  const addResolvedPackage = (entry: unknown) => {
    if (!Array.isArray(entry) || typeof entry[0] !== 'string') return;
    const resolution = entry[0] as string;
    const match = /^(.*)@((?:\d+\.\d+\.\d+)(?:[-+][0-9A-Za-z.-]+)?)$/.exec(resolution);
    if (!match) return;
    const name = match[1];
    const version = cleanSemver(match[2]);
    if (name && version) addDependency(name, version, 'npm');
  };

  if (Array.isArray(lock.packages)) {
    // Bun lockfile v1 stores package records as tuples in an array.
    for (const entry of lock.packages) addResolvedPackage(entry);
  } else {
    // Bun lockfile v2 stores package records in an object keyed by package name.
    for (const entry of Object.values(lock.packages as Record<string, unknown>)) {
      addResolvedPackage(entry);
    }
  }
}

export function collectDependencies(extractDir: string): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  const seen = new Set<string>();
  if (!fs.existsSync(extractDir)) return deps;

  const stack = [extractDir];
  while (stack.length > 0 && deps.length < 400) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const rel = path.relative(extractDir, full).replace(/\\/g, '/');

      if (entry.name === 'bun.lock') {
        try {
          const content = fs.readFileSync(full, 'utf8');
          const addDependency = (name: string, version: string, ecosystem: 'npm') => {
            if (!name || deps.length >= 400) return;
            const key = ecosystem + ':' + name + '@' + version;
            if (seen.has(key)) return;
            seen.add(key);
            deps.push({ name, version, ecosystem, manifestFile: rel });
          };
          addBunLockDependencies(content, addDependency);
        } catch {
          // Ignore malformed Bun lockfiles; other manifests may still provide usable versions.
        }
      } else if (entry.name === 'package.json') {
        try {
          const pkg = JSON.parse(fs.readFileSync(full, 'utf8')) as {
            dependencies?: Record<string, string>;
            devDependencies?: Record<string, string>;
          };
          for (const map of [pkg.dependencies, pkg.devDependencies]) {
            if (!map) continue;
            for (const [name, rawVer] of Object.entries(map)) {
              const ver = cleanSemver(String(rawVer));
              if (!ver) continue;
              const key = `npm:${name}@${ver}`;
              if (seen.has(key)) continue;
              seen.add(key);
              deps.push({ name, version: ver, ecosystem: 'npm', manifestFile: rel });
            }
          }
        } catch {
          // ignore malformed package.json
        }
      } else if (entry.name === 'package-lock.json' || entry.name === 'npm-shrinkwrap.json') {
        try {
          const lock = JSON.parse(fs.readFileSync(full, 'utf8')) as {
            packages?: Record<string, { name?: string; version?: string }>;
            dependencies?: Record<string, { version?: string; dependencies?: Record<string, unknown> }>;
          };
          const addLockedPackage = (name: string, version: string | undefined) => {
            const ver = version ? cleanSemver(version) : null;
            if (!ver || !name || deps.length >= 400) return;
            const key = `npm:${name}@${ver}`;
            if (seen.has(key)) return;
            seen.add(key);
            deps.push({ name, version: ver, ecosystem: 'npm', manifestFile: rel });
          };

          // npm lockfile v2/v3: package records are keyed by node_modules paths.
          for (const [packagePath, info] of Object.entries(lock.packages || {})) {
            const marker = packagePath.lastIndexOf('node_modules/');
            if (marker < 0) continue;
            const packageName = info.name || packagePath.slice(marker + 'node_modules/'.length);
            addLockedPackage(packageName, info.version);
          }

          // npm lockfile v1 fallback: dependencies are nested recursively.
          const visitLegacyDependencies = (
            items: Record<string, { version?: string; dependencies?: Record<string, unknown> }>
          ) => {
            for (const [name, info] of Object.entries(items || {})) {
              addLockedPackage(name, info.version);
              if (info.dependencies && typeof info.dependencies === 'object') {
                visitLegacyDependencies(
                  info.dependencies as Record<string, { version?: string; dependencies?: Record<string, unknown> }>
                );
              }
            }
          };
          if (!lock.packages || Object.keys(lock.packages).length === 0) {
            visitLegacyDependencies(lock.dependencies || {});
          }
        } catch {
          // Ignore malformed lockfiles; other manifests may still provide usable versions.
        }
      } else if (entry.name === 'requirements.txt') {
        try {
          const lines = fs.readFileSync(full, 'utf8').split('\n');
          for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) continue;
            const match = /^([A-Za-z0-9_.-]+)\s*==\s*([0-9A-Za-z._-]+)/.exec(trimmed);
            if (!match) continue;
            const [, name, ver] = match;
            const key = `PyPI:${name}@${ver}`;
            if (seen.has(key)) continue;
            seen.add(key);
            deps.push({ name, version: ver, ecosystem: 'PyPI', manifestFile: rel });
          }
        } catch {
          // ignore
        }
      } else if (entry.name === 'go.mod') {
        try {
          const lines = fs.readFileSync(full, 'utf8').split('\n');
          for (const line of lines) {
            const trimmed = line.trim();
            const match = /^([a-zA-Z0-9._\-/]+)\s+v([0-9]+\.[0-9]+\.[0-9]+[^\s]*)/.exec(trimmed);
            if (!match) continue;
            const [, name, ver] = match;
            const key = `Go:${name}@${ver}`;
            if (seen.has(key)) continue;
            seen.add(key);
            deps.push({ name, version: ver, ecosystem: 'Go', manifestFile: rel });
          }
        } catch {
          // ignore
        }
      }
    }
  }
  return deps;
}
