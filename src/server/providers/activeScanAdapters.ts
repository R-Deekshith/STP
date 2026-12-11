import fs from 'node:fs';
import { redactSensitiveText } from '../security/crypto.ts';
import {
  collectSourceTextFiles,
  extractCve,
  extractCwe,
  fetchWithTimeout,
  formatRateLimitMessage,
  mapSeverity,
} from './httpUtils.ts';
import { enrichFindingsWithIntelligence } from './intelligenceAdapters.ts';
import type { ProviderAdapter, RawProviderFinding } from './types.ts';

async function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) throw new Error('Operation cancelled by user.');
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error('Operation cancelled by user.'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export function resolveSafeHttpsBase(rawBase: string | undefined, defaultBase: string): string {
  const candidate = (rawBase || defaultBase).trim().replace(/\\/+$/, '');
  let parsed: URL;
  let official: URL;
  try {
    parsed = new URL(candidate);
    official = new URL(defaultBase);
  } catch {
    throw new Error('Invalid provider base URL.');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Provider API base URL must use HTTPS.');
  }
  // Provider API base URLs are outbound server-side destinations. Accept only
  // the provider's fixed official hostname; blocking private IP literals alone
  // is insufficient because attacker-controlled DNS can resolve to private IPs.
  if (
    parsed.hostname.toLowerCase() !== official.hostname.toLowerCase() ||
    parsed.username ||
    parsed.password ||
    (parsed.port && parsed.port !== '443') ||
    (parsed.pathname !== '/' && parsed.pathname !== '') ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error('Custom provider API hosts are blocked; use the official provider endpoint.');
  }
  return official.origin;
}

export interface AquilaxRawFindingInput {
  id?: string;
  _id?: string;
  finding_id?: string;
  rule_id?: string;
  title?: string;
  name?: string;
  vulnerability?: string;
  severity?: string;
  confidence?: string;
  category?: string;
  scanner?: string;
  file?: string;
  path?: string;
  line?: number | string;
  description?: string;
  remediation?: string;
  cve?: string;
  cwe?: string;
  cwe_id?: string | number;
}

export function normalizeAquilaxFinding(
  f: AquilaxRawFindingInput,
  idx: number,
  scanId: string,
  fallbackTarget: string
): RawProviderFinding {
  const cweRaw = f.cwe_id ?? f.cwe;
  const parsedLine = typeof f.line === 'number' ? f.line : Number.isFinite(Number(f.line)) && f.line !== '' && f.line !== undefined ? Number(f.line) : null;
  const title = f.title || f.vulnerability || f.name || `AquilaX Finding #${idx + 1}`;
  return {
    ruleId: `AX-${f.rule_id || f.finding_id || f.id || f._id || idx}`,
    title,
    severity: mapSeverity(f.severity),
    confidence: f.confidence === 'Low' ? 'Low' : f.confidence === 'Medium' ? 'Medium' : 'High',
    category: f.category || 'SAST',
    affectedComponent: f.path || f.file || fallbackTarget,
    lineNumber: parsedLine,
    description: f.description || title || 'Reported by AquilaX API v2.',
    technicalEvidence: `AquilaX Scan ${scanId} · Scanner: ${f.scanner || 'AquilaX'}`,
    remediationGuidance: f.remediation || 'Review and remediate according to AquilaX finding guidance.',
    cveReference: f.cve || extractCve(title) || null,
    cweReference: cweRaw
      ? `CWE-${String(cweRaw).replace(/^CWE-/i, '')}`
      : extractCwe(f.description) || null,
  };
}

export function batchGitGuardianDocuments<T extends { filename: string; document: string }>(
  docs: T[],
  maxDocsPerBatch = 20,
  maxPayloadBytes = 1_400_000
): { batches: T[][]; skippedFiles: string[] } {
  const batches: T[][] = [];
  const skippedFiles: string[] = [];
  let current: T[] = [];
  let currentBytes = 2; // '[]'

  for (const doc of docs) {
    const itemJsonBytes = Buffer.byteLength(
      JSON.stringify({ filename: doc.filename, document: doc.document }),
      'utf8'
    );
    // GitGuardian enforces a 1 MB per-document ceiling and 2 MB total request ceiling
    if (itemJsonBytes > 950_000) {
      skippedFiles.push(doc.filename);
      continue;
    }

    const addedBytes = current.length === 0 ? itemJsonBytes : itemJsonBytes + 1;
    if (current.length >= maxDocsPerBatch || currentBytes + addedBytes > maxPayloadBytes) {
      if (current.length > 0) batches.push(current);
      current = [doc];
      currentBytes = 2 + itemJsonBytes;
    } else {
      current.push(doc);
      currentBytes += addedBytes;
    }
  }
  if (current.length > 0) batches.push(current);
  return { batches, skippedFiles };
}

export interface ProbelyRawFindingInput {
  id: number | string;
  definition?: { name?: string; desc?: string; fix?: string; cwe?: string | number };
  severity?: number | string;
  state?: string;
  url?: string;
  evidence?: unknown;
  cves?: string[];
}

export function normalizeProbelyFinding(
  f: ProbelyRawFindingInput,
  targetId: string,
  fallbackUrl?: string | null
): RawProviderFinding {
  const rawEv = f.evidence;
  let evidenceText: string;
  if (typeof rawEv === 'string') {
    evidenceText = rawEv.trim();
  } else if (rawEv && typeof rawEv === 'object') {
    try {
      evidenceText = JSON.stringify(rawEv);
    } catch {
      evidenceText = '';
    }
  } else {
    evidenceText = '';
  }

  const sevRaw = typeof f.severity === 'string' ? f.severity.toLowerCase() : f.severity;
  const severity: RawProviderFinding['severity'] =
    sevRaw === 40 || sevRaw === 'critical'
      ? 'Critical'
      : sevRaw === 30 || sevRaw === 'high'
      ? 'High'
      : sevRaw === 20 || sevRaw === 'medium'
      ? 'Medium'
      : sevRaw === 10 || sevRaw === 'low'
      ? 'Low'
      : mapSeverity(f.severity);

  return {
    ruleId: `PROBELY-${f.id}`,
    title: f.definition?.name || `Probely Finding #${f.id}`,
    severity,
    confidence: 'High',
    category: 'DAST',
    affectedComponent: f.url || fallbackUrl || `probely-target:${targetId}`,
    lineNumber: null,
    description: f.definition?.desc || 'Detected by Probely DAST scanner.',
    technicalEvidence: redactSensitiveText(
      evidenceText ? evidenceText.slice(0, 1500) : `Probely Finding #${f.id} · State: ${f.state || 'notfixed'}`
    ),
    remediationGuidance: f.definition?.fix || 'Review Probely remediation guidance for this endpoint.',
    cveReference: f.cves?.[0] || null,
    cweReference: f.definition?.cwe ? `CWE-${String(f.definition.cwe).replace(/^CWE-/i, '')}` : null,
  };
}

export const aquilaxAdapter: ProviderAdapter = {
  id: 'aquilax',
  name: 'AquilaX AppSec Platform',
  category: 'SAST',
  secondaryCategories: ['DAST', 'API Security', 'SCA', 'IaC Security'],
  description:
    'Submits Git repositories (Free: Secrets/PII/Compliance/Code Quality) or uploaded ZIPs / Web targets (Ultimate plan) to AquilaX v2 REST API (/api/v2/scan), polls remote scan status, and retrieves normalized findings.',
  integrationMethod: 'Cloud Scan API',
  capabilityMode: 'active_scan',
  authMethod: 'API Access Token (X-AX-KEY header + Org/Group IDs)',
  requiresToken: true,
  supportedInputs: [
    'Git repository URL (Free: Secrets/PII/Compliance/Quality)',
    'Web Target URL (Ultimate plan: DAST)',
    'Uploaded ZIP Archive (Ultimate plan)',
  ],
  pricingQuotaNotes:
    'Free ($0, no card, up to 10 users): unlimited Git repo scans for Secrets, PII, Compliance & Code Quality only. Premium ($19/dev/mo, 14-day trial) adds SAST, SCA, Container, IaC & API Security. Ultimate ($99/dev/mo) adds ZIP upload scans, DAST, Malware & AI code scanning.',
  supportedProjectTypes: ['Source Code', 'Web Application', 'API', 'Infrastructure', 'Container'],
  supportedOutputFormats: ['AquilaX JSON', 'SARIF 2.1.0'],
  documentationUrl: 'https://aquilax.ai/app/api-docs/',
  setupHint: 'Generate an Access Token in AquilaX Profile -> Access Tokens. Org and Group IDs can be auto-discovered or set manually.',
  async validateConnection(token, config) {
    if (!token.trim()) {
      return { valid: false, status: 'Authentication failed', message: 'AquilaX Access Token (X-AX-KEY) is required.' };
    }
    const base = resolveSafeHttpsBase(config.baseUrl, 'https://aquilax.ai');
    const res = await fetchWithTimeout(`${base}/api/v2/profile`, {
      headers: { 'X-AX-KEY': token.trim(), Accept: 'application/json' },
    });

    if (res.status === 401) {
      return { valid: false, status: 'Authentication failed', message: 'AquilaX rejected X-AX-KEY token (HTTP 401).' };
    }
    if (res.status === 403) {
      return { valid: false, status: 'Insufficient permissions', message: 'AquilaX token lacks profile access (HTTP 403).' };
    }
    if (res.status === 429) {
      return { valid: false, status: 'Rate limited', message: 'AquilaX API rate limit exceeded (HTTP 429).' };
    }
    if (!res.ok) {
      return { valid: false, status: 'Unavailable', message: `AquilaX API returned HTTP ${res.status}.` };
    }

    const profile = (await res.json()) as {
      organizations?: Array<{ id?: string; _id?: string; name?: string }>;
      email?: string;
    };
    const orgId = config.organization?.trim() || profile.organizations?.[0]?.id || profile.organizations?.[0]?._id;
    return {
      valid: true,
      status: 'Connected',
      message: `Authenticated to AquilaX${orgId ? ` (Org: ${orgId})` : ''}.`,
      discoveredOrg: orgId,
      version: 'API v2',
    };
  },
  async execute(ctx) {
    if (!ctx.token) throw new Error('AquilaX API token is required.');
    const base = resolveSafeHttpsBase(ctx.providerConfig.baseUrl, 'https://aquilax.ai');
    const headers = {
      'X-AX-KEY': ctx.token.trim(),
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };

    let orgId = ctx.providerConfig.organization?.trim();
    let groupId = ctx.providerConfig.groupId?.trim();

    if (!orgId) {
      const profRes = await fetchWithTimeout(`${base}/api/v2/profile`, { headers }, 12000, ctx.signal);
      if (profRes.ok) {
        const prof = (await profRes.json()) as { organizations?: Array<{ id?: string; _id?: string }> };
        orgId = prof.organizations?.[0]?.id || prof.organizations?.[0]?._id;
      }
    }
    if (!orgId) {
      throw new Error('AquilaX Organization ID is required (could not auto-discover from profile).');
    }

    if (!groupId) {
      const grpRes = await fetchWithTimeout(
        `${base}/api/v2/organization/${encodeURIComponent(orgId)}/groups`,
        { headers },
        12000,
        ctx.signal
      );
      if (grpRes.ok) {
        const grpData = (await grpRes.json()) as { groups?: Array<{ id?: string; _id?: string }> };
        groupId = grpData.groups?.[0]?.id || grpData.groups?.[0]?._id;
      }
    }
    if (!groupId) {
      throw new Error('AquilaX Group ID is required. Configure Group ID in Integration settings.');
    }

    const qs = `org=${encodeURIComponent(orgId)}&group=${encodeURIComponent(groupId)}`;
    let scanId: string | undefined;
    const warnings: string[] = [];

    const resumeRemoteScanId =
      typeof ctx.assessmentConfig.resumeRemoteScanId === 'string' && ctx.assessmentConfig.resumeRemoteScanId.trim()
        ? ctx.assessmentConfig.resumeRemoteScanId.trim()
        : undefined;

    if (resumeRemoteScanId) {
      scanId = resumeRemoteScanId;
    }

    // Fetch existing scan if explicitly requested from Integrations Sync without starting a new scan
    if (!scanId && ctx.assessmentConfig.fetchOnly) {
      const listRes = await fetchWithTimeout(`${base}/api/v2/projects?${qs}`, { headers }, 12000, ctx.signal);
      if (!listRes.ok) throw new Error(`AquilaX projects query failed (HTTP ${listRes.status}).`);
      const listBody = (await listRes.json()) as {
        projects?: Array<{ last_scan_id?: string; latest_scan?: { scan_id?: string; id?: string } }>;
      };
      scanId = listBody.projects?.[0]?.last_scan_id || listBody.projects?.[0]?.latest_scan?.scan_id;
      if (!scanId) {
        return {
          findings: [],
          totalFetched: 0,
          warnings: ['No prior AquilaX scan found in the configured group. Launch an Assessment to trigger a scan.'],
        };
      }
    } else if (!scanId && ctx.zipFilePath && fs.existsSync(ctx.zipFilePath)) {
      const sessRes = await fetchWithTimeout(
        `${base}/api/v2/scan/upload/session?${qs}`,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({ project_name: ctx.projectName.slice(0, 80) }),
        },
        15000,
        ctx.signal
      );

      if (sessRes.status === 401) {
        throw new Error('AquilaX authentication failed (HTTP 401).');
      }
      if (sessRes.status === 429) {
        throw new Error(formatRateLimitMessage('AquilaX', sessRes));
      }
      if (sessRes.status === 400 || sessRes.status === 402 || sessRes.status === 403) {
        const errBody = (await sessRes.json().catch(() => ({}))) as { error?: string; message?: string };
        const isPlanRestricted = errBody.error === 'plan_required' || sessRes.status === 402 || sessRes.status === 403;
        if (isPlanRestricted) {
          if (!ctx.repositoryUrl && !ctx.targetUrl) {
            throw new Error(
              'AquilaX ZIP archive upload requires the Ultimate plan (plan_required). Configure a public Repository URL on the project to use Free/Standard repository scanning.'
            );
          }
          warnings.push(
            'AquilaX ZIP upload requires the Ultimate plan; falling back cleanly to Repository / Target URL scan.'
          );
        } else {
          throw new Error(errBody.message || errBody.error || 'AquilaX upload session rejected (HTTP 400).');
        }
      } else if (!sessRes.ok) {
        throw new Error(`AquilaX upload session failed (HTTP ${sessRes.status}).`);
      } else {
        const sessBody = (await sessRes.json()) as {
          upload_url?: string;
          upload_token?: string;
          scan_id?: string;
        };
        if (!sessBody.upload_url || !sessBody.upload_token) {
          throw new Error('AquilaX did not return an upload_url and upload_token.');
        }
        const putUrl = sessBody.upload_url.startsWith('http') ? sessBody.upload_url : `${base}${sessBody.upload_url}`;
        const zipBuf = fs.readFileSync(ctx.zipFilePath);
        const putRes = await fetchWithTimeout(
          putUrl,
          {
            method: 'PUT',
            headers: {
              'X-Upload-Token': sessBody.upload_token,
              'Content-Type': 'application/zip',
            },
            body: zipBuf,
          },
          60000,
          ctx.signal
        );
        if (!putRes.ok) {
          throw new Error(`AquilaX ZIP upload failed (HTTP ${putRes.status}).`);
        }
        const putBody = (await putRes.json().catch(() => ({}))) as { scan_id?: string };
        scanId = putBody.scan_id || sessBody.scan_id;
      }
    }

    if (!scanId && !ctx.assessmentConfig.fetchOnly) {
      if (!ctx.repositoryUrl && !ctx.targetUrl) {
        throw new Error('AquilaX requires a Repository URL, Target URL, or Ultimate-plan ZIP archive.');
      }
      const payload: Record<string, unknown> = {};
      if (ctx.repositoryUrl) {
        payload.git_uri = ctx.repositoryUrl;
        if (ctx.repositoryBranch?.trim()) {
          payload.branch = ctx.repositoryBranch.trim();
        }
      }
      if (ctx.targetUrl) {
        payload.endpoint_url = ctx.targetUrl;
        if (!ctx.repositoryUrl) payload.source = 'dast';
      }

      const startRes = await fetchWithTimeout(
        `${base}/api/v2/scan?${qs}`,
        { method: 'POST', headers, body: JSON.stringify(payload) },
        20000,
        ctx.signal
      );
      if (startRes.status === 401) throw new Error('AquilaX authentication failed (HTTP 401).');
      if (startRes.status === 429) throw new Error(formatRateLimitMessage('AquilaX', startRes));
      if (!startRes.ok) {
        const errBody = await startRes.text().catch(() => '');
        const cleanErr = redactSensitiveText(errBody.slice(0, 200));
        if (startRes.status === 402 || startRes.status === 403 || errBody.includes('plan_required')) {
          throw new Error(
            !ctx.repositoryUrl && ctx.targetUrl
              ? 'AquilaX DAST URL scanning requires the Ultimate plan (plan_required / HTTP 402-403). Configure a Git Repository URL for Free-tier repository scanning.'
              : `AquilaX scan rejected due to plan permissions (HTTP ${startRes.status}): ${cleanErr}`
          );
        }
        throw new Error(`AquilaX scan submission failed (HTTP ${startRes.status}): ${cleanErr}`);
      }
      const startBody = (await startRes.json().catch(() => ({}))) as { scan_id?: string; id?: string };
      scanId = startBody.scan_id || startBody.id;
    }

    if (!scanId) {
      throw new Error('AquilaX did not return a scan_id.');
    }
    ctx.onProgress?.({ remoteScanId: scanId, phase: 'submitted', note: 'Scan submitted to AquilaX' });

    if (ctx.assessmentConfig.submitOnly === true && !resumeRemoteScanId) {
      return {
        findings: [],
        totalFetched: 0,
        remoteScanId: scanId,
        deferredRemotePoll: true,
        warnings,
      };
    }

    if (resumeRemoteScanId) {
      const stRes = await fetchWithTimeout(
        `${base}/api/v2/scan/${encodeURIComponent(scanId)}/status?${qs}`,
        { headers },
        12000,
        ctx.signal
      );
      if (stRes.status === 401) throw new Error('AquilaX authentication failed (HTTP 401).');
      if (stRes.status === 429) throw new Error(formatRateLimitMessage('AquilaX', stRes));
      if (!stRes.ok) throw new Error(`AquilaX status poll failed (HTTP ${stRes.status}).`);
      const st = (await stRes.json().catch(() => ({}))) as { status?: string; status_message?: string };
      const state = (st.status || '').toUpperCase();
      if (state === 'FAILED' || state === 'CANCELLED') {
        throw new Error(`AquilaX remote scan ${state}: ${redactSensitiveText(st.status_message || 'no details')}`);
      }
      if (state !== 'COMPLETED') {
        return {
          findings: [],
          totalFetched: 0,
          remoteScanId: scanId,
          deferredRemotePoll: true,
          warnings,
        };
      }
    } else if (!ctx.assessmentConfig.fetchOnly) {
      let pollCompleted = false;
      for (let attempt = 0; attempt < 30; attempt++) {
        await sleepWithAbort(4000, ctx.signal);
        const stRes = await fetchWithTimeout(
          `${base}/api/v2/scan/${encodeURIComponent(scanId)}/status?${qs}`,
          { headers },
          12000,
          ctx.signal
        );
        if (stRes.status === 401) throw new Error('AquilaX authentication failed (HTTP 401).');
        if (stRes.status === 429) throw new Error(formatRateLimitMessage('AquilaX', stRes));
        if (!stRes.ok) throw new Error(`AquilaX status poll failed (HTTP ${stRes.status}).`);
        const st = (await stRes.json().catch(() => ({}))) as { status?: string; status_message?: string };
        const state = (st.status || '').toUpperCase();
        ctx.onProgress?.({ remoteScanId: scanId, phase: 'running', note: `AquilaX scan status: ${state || 'RUNNING'}` });
        if (state === 'COMPLETED') {
          pollCompleted = true;
          break;
        }
        if (state === 'FAILED' || state === 'CANCELLED') {
          throw new Error(`AquilaX remote scan ${state}: ${redactSensitiveText(st.status_message || 'no details')}`);
        }
      }
      if (!pollCompleted) {
        warnings.push(`AquilaX scan ${scanId} did not finish within the 120s polling window; retrieved current findings snapshot.`);
      }
    }

    const resData = await fetchWithTimeout(
      `${base}/api/v2/scan/${encodeURIComponent(scanId)}?${qs}`,
      { headers },
      20000,
      ctx.signal
    );
    if (resData.status === 401) throw new Error('AquilaX authentication failed (HTTP 401).');
    if (resData.status === 429) throw new Error(formatRateLimitMessage('AquilaX', resData));
    if (!resData.ok) throw new Error(`AquilaX scan result fetch failed (HTTP ${resData.status}).`);
    const body = (await resData.json().catch(() => ({}))) as {
      findings?: AquilaxRawFindingInput[];
      results?: AquilaxRawFindingInput[];
    };

    const rawList = body.findings || body.results || [];
    const fallbackTarget = ctx.repositoryUrl || ctx.targetUrl || ctx.projectName;
    const rawFindings: RawProviderFinding[] = rawList.map((f, idx) =>
      normalizeAquilaxFinding(f, idx, scanId!, fallbackTarget)
    );

    const enriched = await enrichFindingsWithIntelligence(rawFindings, ctx.signal);
    return {
      findings: enriched.findings,
      totalFetched: enriched.findings.length,
      remoteScanId: scanId,
      deferredRemotePoll: false,
      warnings: [...warnings, ...enriched.warnings],
    };
  },
};

export const gitguardianAdapter: ProviderAdapter = {
  id: 'gitguardian',
  name: 'GitGuardian Secrets API',
  category: 'Secret Detection',
  secondaryCategories: ['SAST'],
  description:
    'Submits source code files directly to GitGuardian /v1/multiscan API for secret detection and retrieves workspace secret incidents via /v1/incidents/secrets.',
  integrationMethod: 'Cloud Scan API',
  capabilityMode: 'active_scan',
  authMethod: 'API Key (Authorization: Token header)',
  requiresToken: true,
  supportedInputs: ['Uploaded ZIP source files (batched via POST /v1/multiscan)', 'Workspace Incidents Sync'],
  pricingQuotaNotes:
    'Free Developer tier ($0, no card): 10,000 API calls per rolling 30-day window (1 API call per /v1/multiscan batch of up to 20 docs / 2 MB JSON; 1 MB max per document). HTTP 429 on quota limit.',
  supportedProjectTypes: ['Source Code', 'Web Application', 'API', 'Infrastructure', 'Container'],
  supportedOutputFormats: ['GitGuardian JSON'],
  documentationUrl: 'https://api.gitguardian.com/docs',
  setupHint: 'Create a Personal Access Token or Service Account Token in GitGuardian Settings -> API with scan and incidents:read scopes.',
  async validateConnection(token) {
    if (!token.trim()) {
      return { valid: false, status: 'Authentication failed', message: 'GitGuardian API token is required.' };
    }

    const headers = {
      Authorization: `Token ${token.trim()}`,
      Accept: 'application/json',
    };

    const selfRes = await fetchWithTimeout('https://api.gitguardian.com/v1/api_tokens/self', { headers }, 10000);
    if (selfRes.status === 401) {
      return { valid: false, status: 'Authentication failed', message: 'GitGuardian rejected the API token (HTTP 401).' };
    }
    if (selfRes.status === 429) {
      return { valid: false, status: 'Rate limited', message: formatRateLimitMessage('GitGuardian', selfRes) };
    }
    if (selfRes.ok) {
      const info = (await selfRes.json()) as { scopes?: string[]; name?: string };
      return {
        valid: true,
        status: 'Connected',
        message: `Authenticated to GitGuardian${info.name ? ` (${info.name})` : ''}. Scopes: ${(info.scopes || []).join(', ') || 'verified'}.`,
        version: 'API v1',
      };
    }

    // Fallback check against incidents endpoint if token lacks api_tokens:read
    const incRes = await fetchWithTimeout('https://api.gitguardian.com/v1/incidents/secrets?per_page=1', { headers }, 10000);
    if (incRes.status === 401) {
      return { valid: false, status: 'Authentication failed', message: 'GitGuardian rejected the API token (HTTP 401).' };
    }
    if (incRes.status === 403) {
      return { valid: false, status: 'Insufficient permissions', message: 'Token accepted, but lacks scan/incidents permissions (HTTP 403).' };
    }
    if (incRes.status === 429) {
      return { valid: false, status: 'Rate limited', message: formatRateLimitMessage('GitGuardian', incRes) };
    }
    if (!incRes.ok) {
      return { valid: false, status: 'Unavailable', message: `GitGuardian API returned HTTP ${incRes.status}.` };
    }
    return { valid: true, status: 'Connected', message: 'Authenticated to GitGuardian API v1.', version: 'API v1' };
  },
  async execute(ctx) {
    if (!ctx.token) throw new Error('GitGuardian API token is required.');
    const headers = {
      Authorization: `Token ${ctx.token.trim()}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };
    const findings: RawProviderFinding[] = [];
    const warnings: string[] = [];

    if (!ctx.assessmentConfig.fetchOnly && ctx.extractDir && fs.existsSync(ctx.extractDir)) {
      const docs = collectSourceTextFiles(ctx.extractDir, 60, 900_000);
      if (docs.length === 0) {
        warnings.push('No readable source text files found in uploaded ZIP archive.');
      }
      const { batches, skippedFiles } = batchGitGuardianDocuments(docs, 20, 1_400_000);
      if (skippedFiles.length > 0) {
        warnings.push(`Skipped ${skippedFiles.length} oversized file(s) exceeding GitGuardian's 1 MB document limit.`);
      }

      for (let bIdx = 0; bIdx < batches.length; bIdx++) {
        const batch = batches[bIdx];
        ctx.onProgress?.({
          phase: bIdx === 0 ? 'submitted' : 'running',
          note: `Scanning batch ${bIdx + 1}/${batches.length} (${batch.length} files) via GitGuardian`,
        });
        const res = await fetchWithTimeout(
          'https://api.gitguardian.com/v1/multiscan',
          {
            method: 'POST',
            headers,
            body: JSON.stringify(batch.map((d) => ({ filename: d.filename, document: d.document }))),
          },
          30000,
          ctx.signal
        );
        if (res.status === 401) throw new Error('GitGuardian authentication failed (HTTP 401).');
        if (res.status === 403) throw new Error('GitGuardian token lacks "scan" scope (HTTP 403).');
        if (res.status === 429) throw new Error(formatRateLimitMessage('GitGuardian', res));
        if (res.status === 400 || res.status === 413) {
          const errText = await res.text().catch(() => '');
          throw new Error(`GitGuardian multiscan payload rejected (HTTP ${res.status}): ${redactSensitiveText(errText.slice(0, 200))}`);
        }
        if (!res.ok) throw new Error(`GitGuardian multiscan error: HTTP ${res.status}`);

        const scanResults = (await res.json()) as Array<{
          policy_breaks?: Array<{
            type?: string;
            break_type?: string;
            policy?: string;
            validity?: string;
            detector?: { display_name?: string; name?: string };
            matches?: Array<{ type?: string; match?: string; line_start?: number; pre_line_start?: number }>;
          }>;
        }>;

        scanResults.forEach((fileRes, idx) => {
          const doc = batch[idx];
          for (const pb of fileRes.policy_breaks || []) {
            const firstMatch = pb.matches?.[0];
            const breakName = pb.detector?.display_name || pb.detector?.name || pb.type || pb.break_type || pb.policy || 'Credential Detected';
            const redactedSnippet = redactSensitiveText(firstMatch?.match || '[SECRET MATCH]');
            findings.push({
              ruleId: `GG-${breakName.replace(/\s+/g, '_').toUpperCase()}`,
              title: `Exposed Secret: ${breakName}`,
              severity: pb.validity === 'valid' ? 'Critical' : 'High',
              confidence: pb.validity === 'valid' ? 'High' : 'Medium',
              category: 'Secret Detection',
              affectedComponent: doc.filename,
              lineNumber: firstMatch?.pre_line_start ?? firstMatch?.line_start ?? null,
              description: `GitGuardian Content Scan API detected "${breakName}" (${pb.policy || 'Secrets detection'}) in ${doc.filename}.`,
              technicalEvidence: `Validity: ${pb.validity || 'unknown'} · Redacted match: ${redactedSnippet.slice(0, 48)}`,
              remediationGuidance: 'Revoke and rotate the exposed credential immediately, then move secrets to a secure secret manager or environment variables.',
              cweReference: 'CWE-798',
            });
          }
        });
      }
      return { findings, totalFetched: findings.length, warnings };
    }

    // Retrieve existing GitGuardian workspace incidents
    const incRes = await fetchWithTimeout(
      'https://api.gitguardian.com/v1/incidents/secrets?per_page=50',
      { headers },
      15000,
      ctx.signal
    );
    if (incRes.status === 401) throw new Error('GitGuardian authentication failed (HTTP 401).');
    if (incRes.status === 403) throw new Error('GitGuardian token lacks "incidents:read" scope (HTTP 403).');
    if (incRes.status === 429) throw new Error(formatRateLimitMessage('GitGuardian', incRes));
    if (!incRes.ok) throw new Error(`GitGuardian incidents API error: HTTP ${incRes.status}`);

    const incidents = (await incRes.json()) as Array<{
      id: number;
      detector?: { display_name?: string; name?: string };
      severity?: string;
      status?: string;
      validity?: string;
      gitguardian_url?: string;
      occurrences_count?: number;
    }>;

    for (const inc of incidents) {
      findings.push({
        ruleId: `GG-INC-${inc.id}`,
        title: `GitGuardian Incident #${inc.id}: ${inc.detector?.display_name || inc.detector?.name || 'Secret'}`,
        severity: mapSeverity(inc.severity || (inc.validity === 'valid' ? 'critical' : 'high')),
        confidence: 'High',
        category: 'Secret Detection',
        affectedComponent: `gitguardian-incident:${inc.id}`,
        lineNumber: null,
        description: `Imported existing GitGuardian secret incident (${inc.status || 'open'}). Occurrences: ${inc.occurrences_count ?? 1}.`,
        technicalEvidence: `Incident #${inc.id} · Validity: ${inc.validity || 'unknown'} · ${inc.gitguardian_url || ''}`,
        remediationGuidance: 'Revoke the exposed secret and resolve the incident in GitGuardian.',
        cweReference: 'CWE-798',
      });
    }

    return { findings, totalFetched: findings.length, warnings };
  },
};

async function getAikidoBearerToken(rawCredential: string, base: string, signal?: AbortSignal): Promise<string> {
  const trimmed = rawCredential.trim();
  if (trimmed.startsWith('{')) {
    let parsed: { clientId?: string; clientSecret?: string };
    try {
      parsed = JSON.parse(trimmed) as { clientId?: string; clientSecret?: string };
    } catch {
      throw new Error('Aikido JSON credentials are malformed JSON.');
    }
    if (!parsed.clientId || !parsed.clientSecret) {
      throw new Error('Aikido JSON credentials must include clientId and clientSecret.');
    }
    const basic = Buffer.from(`${parsed.clientId}:${parsed.clientSecret}`).toString('base64');
    const tokRes = await fetchWithTimeout(
      `${base}/api/oauth/token`,
      {
        method: 'POST',
        headers: { Authorization: `Basic ${basic}`, 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ grant_type: 'client_credentials' }),
      },
      12000,
      signal
    );
    if (!tokRes.ok) {
      throw new Error(`Aikido OAuth token exchange failed (HTTP ${tokRes.status}).`);
    }
    const tok = (await tokRes.json()) as { access_token?: string };
    if (!tok.access_token) throw new Error('Aikido OAuth response did not include access_token.');
    return tok.access_token;
  }

  if (trimmed.includes(':') && !trimmed.startsWith('eyJ')) {
    const basic = Buffer.from(trimmed).toString('base64');
    const tokRes = await fetchWithTimeout(
      `${base}/api/oauth/token`,
      {
        method: 'POST',
        headers: { Authorization: `Basic ${basic}`, 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ grant_type: 'client_credentials' }),
      },
      12000,
      signal
    );
    if (!tokRes.ok) {
      throw new Error(`Aikido OAuth token exchange failed (HTTP ${tokRes.status}).`);
    }
    const tok = (await tokRes.json()) as { access_token?: string };
    if (!tok.access_token) throw new Error('Aikido OAuth response did not include access_token.');
    return tok.access_token;
  }

  return trimmed;
}

export const aikidoAdapter: ProviderAdapter = {
  id: 'aikido',
  name: 'Aikido Security Platform',
  category: 'DAST',
  secondaryCategories: ['SAST', 'SCA', 'Container Security', 'IaC Security'],
  description:
    'Authenticates via Aikido OAuth 2.0 client_credentials, triggers domain or container scans via /api/public/v1, and retrieves prioritized issues with EPSS metadata.',
  integrationMethod: 'Cloud Scan API',
  capabilityMode: 'active_scan',
  authMethod: 'OAuth 2.0 Client Credentials (client_id:client_secret) or Bearer JWT',
  requiresToken: true,
  supportedInputs: ['Aikido Domain ID (DAST scan)', 'Container Repo ID (Container scan)', 'Workspace Open Issues Sync'],
  pricingQuotaNotes: 'Public REST API requires Aikido Pro or Enterprise plan.',
  supportedProjectTypes: ['Web Application', 'API', 'Container', 'Source Code', 'Infrastructure'],
  supportedOutputFormats: ['Aikido JSON'],
  documentationUrl: 'https://apidocs.aikido.dev/',
  setupHint: 'Create REST API Client Credentials in Aikido Settings -> Integrations -> REST API and enter "client_id:client_secret".',
  async validateConnection(token, config) {
    if (!token.trim()) {
      return { valid: false, status: 'Authentication failed', message: 'Aikido client_id:client_secret or Bearer token is required.' };
    }
    const base = resolveSafeHttpsBase(config.baseUrl, 'https://app.aikido.dev');
    let bearer: string;
    try {
      bearer = await getAikidoBearerToken(token, base);
    } catch (err) {
      return {
        valid: false,
        status: 'Authentication failed',
        message: err instanceof Error ? err.message : 'Aikido OAuth failed.',
      };
    }

    const res = await fetchWithTimeout(`${base}/api/public/v1/open-issue-groups?per_page=1`, {
      headers: { Authorization: `Bearer ${bearer}`, Accept: 'application/json' },
    });
    if (res.status === 401) return { valid: false, status: 'Authentication failed', message: 'Aikido Bearer token rejected (HTTP 401).' };
    if (res.status === 403) return { valid: false, status: 'Insufficient permissions', message: 'Aikido token lacks public API scope (HTTP 403).' };
    if (res.status === 429) return { valid: false, status: 'Rate limited', message: 'Aikido API rate limit exceeded (HTTP 429).' };
    if (!res.ok) return { valid: false, status: 'Unavailable', message: `Aikido API returned HTTP ${res.status}.` };

    return { valid: true, status: 'Connected', message: 'Authenticated to Aikido Security Public API v1.', version: 'Public API v1' };
  },
  async execute(ctx) {
    if (!ctx.token) throw new Error('Aikido credentials are required.');
    const base = resolveSafeHttpsBase(ctx.providerConfig.baseUrl, 'https://app.aikido.dev');
    const bearer = await getAikidoBearerToken(ctx.token, base, ctx.signal);
    const headers = {
      Authorization: `Bearer ${bearer}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };
    const warnings: string[] = [];

    const domainId = ctx.providerConfig.domainId?.trim() || (typeof ctx.assessmentConfig.domainId === 'string' ? ctx.assessmentConfig.domainId : '');
    const containerRepoId = ctx.providerConfig.containerRepoId?.trim() || (typeof ctx.assessmentConfig.containerRepoId === 'string' ? ctx.assessmentConfig.containerRepoId : '');

    if (!ctx.assessmentConfig.fetchOnly) {
      if (domainId) {
        const dRes = await fetchWithTimeout(
          `${base}/api/public/v1/domains/scan`,
          { method: 'POST', headers, body: JSON.stringify({ domain_id: Number(domainId) || domainId }) },
          15000,
          ctx.signal
        );
        if (dRes.status === 401) throw new Error('Aikido authentication failed (HTTP 401).');
        if (dRes.status === 402 || dRes.status === 403) {
          throw new Error(`Aikido domain scan rejected due to plan or permissions (HTTP ${dRes.status}).`);
        }
        if (dRes.status === 429) throw new Error('Aikido API rate limit exceeded (HTTP 429).');
        if (!dRes.ok) {
          throw new Error(`Aikido domain scan trigger failed (HTTP ${dRes.status}).`);
        }
        ctx.onProgress?.({ note: `Triggered Aikido domain scan for domain_id=${domainId}` });
      }
      if (containerRepoId) {
        const cRes = await fetchWithTimeout(
          `${base}/api/public/v1/containers/${encodeURIComponent(containerRepoId)}/scan`,
          { method: 'POST', headers },
          15000,
          ctx.signal
        );
        if (cRes.status === 401) throw new Error('Aikido authentication failed (HTTP 401).');
        if (cRes.status === 402 || cRes.status === 403) {
          throw new Error(`Aikido container scan rejected due to plan or permissions (HTTP ${cRes.status}).`);
        }
        if (cRes.status === 429) throw new Error('Aikido API rate limit exceeded (HTTP 429).');
        if (!cRes.ok) {
          throw new Error(`Aikido container scan trigger failed (HTTP ${cRes.status}).`);
        }
        ctx.onProgress?.({ note: `Triggered Aikido container scan for repo=${containerRepoId}` });
      }
      if (!domainId && !containerRepoId) {
        warnings.push('No Domain ID or Container Repo ID configured; retrieving current open Aikido issue groups instead.');
      }
    }

    const grpRes = await fetchWithTimeout(
      `${base}/api/public/v1/open-issue-groups?per_page=50`,
      { headers },
      15000,
      ctx.signal
    );
    if (grpRes.status === 401) throw new Error('Aikido authentication failed (HTTP 401).');
    if (grpRes.status === 403) throw new Error('Aikido token lacks public API read permissions (HTTP 403).');
    if (grpRes.status === 429) throw new Error('Aikido API rate limit exceeded (HTTP 429).');
    if (!grpRes.ok) throw new Error(`Aikido open-issue-groups failed (HTTP ${grpRes.status}).`);
    const groups = (await grpRes.json()) as Array<{
      id?: number | string;
      group_id?: number | string;
      title?: string;
      rule?: string;
      severity?: string;
      severity_score?: number;
      type?: string;
      attack_surface?: string;
      cve_ids?: string[];
      affected_file?: string;
      affected_package?: string;
    }>;

    const rawFindings: RawProviderFinding[] = groups.map((g, idx) => {
      const cve = g.cve_ids?.[0] || extractCve(g.title) || null;
      return {
        ruleId: `AIKIDO-${g.id || g.group_id || idx}`,
        title: g.title || g.rule || `Aikido Issue Group #${g.id || idx}`,
        severity: mapSeverity(g.severity ?? g.severity_score),
        confidence: 'High',
        category: g.attack_surface === 'docker_container' ? 'Container Security' : g.type === 'dast' ? 'DAST' : 'SAST',
        affectedComponent: g.affected_file || g.affected_package || g.attack_surface || ctx.projectName,
        lineNumber: null,
        description: `Aikido Security issue (${g.type || g.attack_surface || 'code'}) with severity score ${g.severity_score ?? 'N/A'}.`,
        technicalEvidence: `Aikido Group ID: ${g.id || g.group_id} · Attack Surface: ${g.attack_surface || 'unknown'}`,
        remediationGuidance: 'Review and remediate in Aikido Security dashboard.',
        cveReference: cve,
      };
    });

    const enriched = await enrichFindingsWithIntelligence(rawFindings, ctx.signal);
    return {
      findings: enriched.findings,
      totalFetched: enriched.findings.length,
      warnings: [...warnings, ...enriched.warnings],
    };
  },
};

export const probelyAdapter: ProviderAdapter = {
  id: 'probely',
  name: 'Probely DAST & API Scanner',
  category: 'DAST',
  secondaryCategories: ['API Security'],
  description:
    'Triggers dynamic scans via Probely API (POST /targets/{id}/scan_now/), polls scan progress, and imports findings. Free plan runs Lightning Scans (SSL/TLS, security headers, cookies); full XSS/SQLi DAST & OpenAPI API scanning require paid tiers.',
  integrationMethod: 'Cloud Scan API',
  capabilityMode: 'active_scan',
  authMethod: 'JWT API Key (Authorization: JWT <token>)',
  requiresToken: true,
  supportedInputs: ['Probely Target ID (Web App; API Schema on paid tiers)'],
  pricingQuotaNotes:
    'Free ($0, no card): up to 5 targets, full API access (scan_now), 5 scan hours/month executing Lightning Scans (~1-min SSL/TLS, header & cookie checks). Full XSS/SQLi DAST and OpenAPI/Swagger API schema scanning require paid Starter/Pro/Premium plans.',
  supportedProjectTypes: ['Web Application', 'API'],
  supportedOutputFormats: ['Probely JSON'],
  documentationUrl: 'https://developers.probely.com/api/v1/docs/',
  setupHint: 'Generate an API Key in Probely Target Settings -> Integrations and configure Target ID.',
  async validateConnection(token, config) {
    if (!token.trim()) {
      return { valid: false, status: 'Authentication failed', message: 'Probely JWT token is required.' };
    }
    const headers = { Authorization: `JWT ${token.trim()}`, Accept: 'application/json' };
    const profRes = await fetchWithTimeout('https://api.probely.com/profile/', { headers }, 10000);
    if (profRes.status === 401) return { valid: false, status: 'Authentication failed', message: 'Probely rejected JWT token (HTTP 401).' };
    if (profRes.status === 403) return { valid: false, status: 'Insufficient permissions', message: 'Probely token lacks permissions (HTTP 403).' };
    if (profRes.status === 429) return { valid: false, status: 'Rate limited', message: formatRateLimitMessage('Probely', profRes) };
    if (!profRes.ok) return { valid: false, status: 'Unavailable', message: `Probely API returned HTTP ${profRes.status}.` };

    if (config.targetId?.trim()) {
      const tRes = await fetchWithTimeout(
        `https://api.probely.com/targets/${encodeURIComponent(config.targetId.trim())}/`,
        { headers },
        10000
      );
      if (!tRes.ok) {
        return { valid: false, status: 'Insufficient permissions', message: `Probely target "${config.targetId}" inaccessible (HTTP ${tRes.status}).` };
      }
      const targetObj = (await tRes.json().catch(() => ({}))) as { name?: string; site?: { url?: string } };
      return {
        valid: true,
        status: 'Connected',
        message: `Authenticated to Probely target "${targetObj.name || targetObj.site?.url || config.targetId.trim()}".`,
        discoveredTargetId: config.targetId.trim(),
        version: 'API v1',
      };
    }

    // Auto-discover the first accessible Probely target when targetId is not explicitly supplied
    const listRes = await fetchWithTimeout('https://api.probely.com/targets/?page_size=5', { headers }, 10000);
    if (listRes.ok) {
      const body = (await listRes.json().catch(() => ({}))) as {
        results?: Array<{ id: string; name?: string; site?: { url?: string } }>;
      };
      const first = body.results?.[0];
      if (first?.id) {
        return {
          valid: true,
          status: 'Connected',
          message: `Authenticated to Probely API (auto-selected target "${first.name || first.site?.url || first.id}", ID: ${first.id}).`,
          discoveredTargetId: first.id,
          version: 'API v1',
        };
      }
      return {
        valid: true,
        status: 'Connected',
        message: 'Authenticated to Probely API (no targets found yet — add & verify a target in Probely first).',
        version: 'API v1',
      };
    }

    return { valid: true, status: 'Connected', message: 'Authenticated to Probely API.', version: 'API v1' };
  },
  async execute(ctx) {
    if (!ctx.token) throw new Error('Probely JWT token is required.');
    const headers = {
      Authorization: `JWT ${ctx.token.trim()}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };

    let targetId = ctx.providerConfig.targetId?.trim();
    if (!targetId) {
      const tRes = await fetchWithTimeout('https://api.probely.com/targets/', { headers }, 12000, ctx.signal);
      if (tRes.ok) {
        const body = (await tRes.json()) as { results?: Array<{ id: string }> };
        targetId = body.results?.[0]?.id;
      }
    }
    if (!targetId) {
      throw new Error('Probely Target ID is required. Create/verify a Target in Probely or set Target ID in Integration settings.');
    }

    let remoteScanId: string | undefined;
    const warnings: string[] = [];
    const resumeRemoteScanId =
      typeof ctx.assessmentConfig.resumeRemoteScanId === 'string' && ctx.assessmentConfig.resumeRemoteScanId.trim()
        ? ctx.assessmentConfig.resumeRemoteScanId.trim()
        : undefined;

    if (resumeRemoteScanId) {
      remoteScanId = resumeRemoteScanId;
      const poll = await fetchWithTimeout(
        `https://api.probely.com/targets/${encodeURIComponent(targetId)}/scans/${encodeURIComponent(remoteScanId)}/`,
        { headers },
        12000,
        ctx.signal
      );
      if (poll.status === 401 || poll.status === 403) {
        throw new Error(`Probely authentication failed during status poll (HTTP ${poll.status}).`);
      }
      if (poll.status === 429) throw new Error(formatRateLimitMessage('Probely', poll));
      if (!poll.ok) throw new Error(`Probely scan poll failed (HTTP ${poll.status}).`);
      const st = (await poll.json().catch(() => ({}))) as { status?: string };
      if (st.status === 'failed' || st.status === 'canceled') {
        throw new Error(`Probely scan ended with status "${st.status}".`);
      }
      if (st.status !== 'completed' && st.status !== 'completed_with_errors') {
        return {
          findings: [],
          totalFetched: 0,
          remoteScanId,
          deferredRemotePoll: true,
          warnings,
        };
      }
      if (st.status === 'completed_with_errors') {
        warnings.push(`Probely scan ${remoteScanId} finished with status "completed_with_errors".`);
      }
    } else if (!ctx.assessmentConfig.fetchOnly) {
      const startRes = await fetchWithTimeout(
        `https://api.probely.com/targets/${encodeURIComponent(targetId)}/scan_now/`,
        { method: 'POST', headers, body: JSON.stringify({}) },
        15000,
        ctx.signal
      );
      if (startRes.status === 401) throw new Error('Probely authentication failed (HTTP 401).');
      if (startRes.status === 402 || startRes.status === 403) {
        throw new Error(`Probely cannot start scans on this target due to plan or permissions (HTTP ${startRes.status}).`);
      }
      if (startRes.status === 429) throw new Error(formatRateLimitMessage('Probely', startRes));
      if (!startRes.ok) {
        const errText = await startRes.text().catch(() => '');
        let detail = errText;
        try {
          const parsed = JSON.parse(errText) as { detail?: string; non_field_errors?: string[] };
          detail = parsed.detail || parsed.non_field_errors?.[0] || errText;
        } catch {
          // keep plain text
        }
        throw new Error(
          `Probely scan_now failed (HTTP ${startRes.status})${detail ? `: ${redactSensitiveText(detail.slice(0, 220))}` : '.'}`
        );
      }

      const scanObj = (await startRes.json().catch(() => ({}))) as { id?: string; status?: string };
      remoteScanId = scanObj.id;
      ctx.onProgress?.({ remoteScanId, phase: 'submitted', note: `Probely scan ${remoteScanId} submitted` });

      if (ctx.assessmentConfig.submitOnly === true && remoteScanId) {
        return {
          findings: [],
          totalFetched: 0,
          remoteScanId,
          deferredRemotePoll: true,
          warnings,
        };
      }

      if (remoteScanId) {
        let pollCompleted = false;
        for (let i = 0; i < 30; i++) {
          await sleepWithAbort(4000, ctx.signal);
          const poll = await fetchWithTimeout(
            `https://api.probely.com/targets/${encodeURIComponent(targetId)}/scans/${encodeURIComponent(remoteScanId)}/`,
            { headers },
            12000,
            ctx.signal
          );
          if (poll.status === 401 || poll.status === 403) {
            throw new Error(`Probely authentication failed during scan polling (HTTP ${poll.status}).`);
          }
          if (poll.status === 429) throw new Error(formatRateLimitMessage('Probely', poll));
          if (!poll.ok) break;
          const st = (await poll.json().catch(() => ({}))) as { status?: string };
          ctx.onProgress?.({ remoteScanId, phase: 'running', note: `Probely scan status: ${st.status || 'running'}` });
          if (st.status === 'completed' || st.status === 'completed_with_errors') {
            pollCompleted = true;
            if (st.status === 'completed_with_errors') {
              warnings.push(`Probely scan ${remoteScanId} finished with status "completed_with_errors".`);
            }
            break;
          }
          if (st.status === 'failed' || st.status === 'canceled') {
            throw new Error(`Probely scan ended with status "${st.status}".`);
          }
        }
        if (!pollCompleted) {
          warnings.push(`Probely scan ${remoteScanId} is still running after 120s; retrieved current target findings snapshot.`);
        }
      }
    }

    const fRes = await fetchWithTimeout(
      `https://api.probely.com/targets/${encodeURIComponent(targetId)}/findings/?page_size=50`,
      { headers },
      15000,
      ctx.signal
    );
    if (fRes.status === 429) throw new Error(formatRateLimitMessage('Probely', fRes));
    if (!fRes.ok) throw new Error(`Probely findings fetch failed (HTTP ${fRes.status}).`);
    const fBody = (await fRes.json().catch(() => ({}))) as {
      results?: ProbelyRawFindingInput[];
    };

    const rawFindings: RawProviderFinding[] = (fBody.results || []).map((f) =>
      normalizeProbelyFinding(f, targetId!, ctx.targetUrl)
    );

    const enriched = await enrichFindingsWithIntelligence(rawFindings, ctx.signal);
    return {
      findings: enriched.findings,
      totalFetched: enriched.findings.length,
      remoteScanId,
      deferredRemotePoll: false,
      warnings: [...warnings, ...enriched.warnings],
    };
  },
};

export const beaglesecurityAdapter: ProviderAdapter = {
  id: 'beaglesecurity',
  name: 'Beagle Security DAST & API',
  category: 'DAST',
  secondaryCategories: ['API Security'],
  description:
    'Starts automated penetration tests via Beagle Security REST v2 (/rest/v2/test/start) and retrieves JSON vulnerability results (/rest/v2/test/result).',
  integrationMethod: 'Cloud Scan API',
  capabilityMode: 'active_scan',
  authMethod: 'Access Token + Application Token',
  requiresToken: true,
  supportedInputs: ['Beagle Application Token (Web App / API)'],
  pricingQuotaNotes: 'Automated API testing requires Beagle Security Advanced or Essential/Enterprise API-enabled plan (returns PLAN_NOT_SUPPORTED otherwise).',
  supportedProjectTypes: ['Web Application', 'API'],
  supportedOutputFormats: ['Beagle Security JSON'],
  documentationUrl: 'https://beaglesecurity.com/developer/apidoc',
  setupHint: 'Provide your Beagle Personal Access Token as API Token and Application Token in configuration.',
  async validateConnection(token, config) {
    if (!token.trim() || !config.applicationToken?.trim()) {
      return {
        valid: false,
        status: 'Authentication failed',
        message: 'Both Beagle Security Access Token and Application Token are required.',
      };
    }

    const sessionsUrl = `https://api.beaglesecurity.com/rest/v2/test/sessions?application_token=${encodeURIComponent(
      config.applicationToken.trim()
    )}`;
    const res = await fetchWithTimeout(
      sessionsUrl,
      {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${token.trim()}`,
          Accept: 'application/json',
        },
      },
      12000
    );

    if (res.status === 429) {
      return { valid: false, status: 'Rate limited', message: 'Beagle Security API rate limit exceeded (HTTP 429).' };
    }
    const contentType = res.headers.get('content-type') || '';
    const body = contentType.includes('application/json')
      ? ((await res.json().catch(() => ({}))) as { status?: string; code?: string; message?: string })
      : {};
    const code = (body.code || body.status || '').toUpperCase();
    if (code === 'NOT_AUTHORIZED' || res.status === 401 || res.status === 403) {
      return {
        valid: false,
        status: 'Authentication failed',
        message: body.message || `Beagle Security rejected credentials (HTTP ${res.status}).`,
      };
    }
    if (code === 'PLAN_NOT_SUPPORTED' || res.status === 402) {
      return {
        valid: false,
        status: 'Plan restricted',
        message: body.message || 'Beagle Security API requires a paid API-enabled plan (PLAN_NOT_SUPPORTED).',
      };
    }
    if (!res.ok) {
      return { valid: false, status: 'Unavailable', message: body.message || `Beagle Security API returned HTTP ${res.status}.` };
    }

    return { valid: true, status: 'Connected', message: 'Authenticated to Beagle Security REST API v2.', version: 'REST v2' };
  },
  async execute(ctx) {
    if (!ctx.token || !ctx.providerConfig.applicationToken?.trim()) {
      throw new Error('Beagle Security Access Token and Application Token are required.');
    }
    const accessToken = ctx.token.trim();
    const applicationToken = ctx.providerConfig.applicationToken.trim();
    const authHeaders = {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    };

    let resultToken: string | undefined;
    const warnings: string[] = [];
    const resumeRemoteScanId =
      typeof ctx.assessmentConfig.resumeRemoteScanId === 'string' && ctx.assessmentConfig.resumeRemoteScanId.trim()
        ? ctx.assessmentConfig.resumeRemoteScanId.trim()
        : undefined;

    if (resumeRemoteScanId) {
      resultToken = resumeRemoteScanId;
      const stRes = await fetchWithTimeout(
        `https://api.beaglesecurity.com/rest/v2/test/status?application_token=${encodeURIComponent(
          applicationToken
        )}&result_token=${encodeURIComponent(resultToken)}`,
        { method: 'GET', headers: authHeaders },
        12000,
        ctx.signal
      );
      if (stRes.status === 401 || stRes.status === 403) {
        throw new Error(`Beagle Security authentication failed during status polling (HTTP ${stRes.status}).`);
      }
      if (stRes.status === 429) throw new Error(formatRateLimitMessage('Beagle Security', stRes));
      if (!stRes.ok) throw new Error(`Beagle status poll failed (HTTP ${stRes.status}).`);
      const st = (await stRes.json().catch(() => ({}))) as { status?: string; progress?: string };
      const state = (st.progress || st.status || '').toUpperCase();
      if (state === 'FAILED' || state === 'STOPPED') {
        throw new Error(`Beagle test ended with status: ${state}`);
      }
      if (state !== 'FINISHED' && state !== 'COMPLETED') {
        return {
          findings: [],
          totalFetched: 0,
          remoteScanId: resultToken,
          deferredRemotePoll: true,
          warnings,
        };
      }
    } else if (ctx.assessmentConfig.fetchOnly) {
      const sessRes = await fetchWithTimeout(
        `https://api.beaglesecurity.com/rest/v2/test/sessions?application_token=${encodeURIComponent(applicationToken)}`,
        { method: 'GET', headers: authHeaders },
        12000,
        ctx.signal
      );
      if (sessRes.status === 401 || sessRes.status === 403) throw new Error(`Beagle Security authentication failed (HTTP ${sessRes.status}).`);
      if (sessRes.status === 429) throw new Error(formatRateLimitMessage('Beagle Security', sessRes));
      if (!sessRes.ok) throw new Error(`Beagle sessions query failed (HTTP ${sessRes.status}).`);
      const sessBody = (await sessRes.json()) as { result?: Array<{ result_token?: string }>; sessions?: Array<{ result_token?: string }> };
      resultToken = sessBody.result?.[0]?.result_token || sessBody.sessions?.[0]?.result_token;
      if (!resultToken) {
        return { findings: [], totalFetched: 0, warnings: ['No prior Beagle Security test sessions found for this application.'] };
      }
    } else {
      const startRes = await fetchWithTimeout(
        'https://api.beaglesecurity.com/rest/v2/test/start',
        {
          method: 'POST',
          headers: { ...authHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({ applicationToken }),
        },
        15000,
        ctx.signal
      );
      const contentType = startRes.headers.get('content-type') || '';
      const startBody = contentType.includes('application/json')
        ? ((await startRes.json().catch(() => ({}))) as {
            status?: string;
            code?: string;
            message?: string;
            result_token?: string;
            resultToken?: string;
          })
        : {};
      if (startBody.code === 'PLAN_NOT_SUPPORTED' || startRes.status === 402) {
        throw new Error('Beagle Security API plan restriction: PLAN_NOT_SUPPORTED.');
      }
      if (startBody.code === 'NOT_AUTHORIZED' || startRes.status === 401 || startRes.status === 403) {
        throw new Error(`Beagle Security authentication failed (HTTP ${startRes.status}).`);
      }
      if (startRes.status === 429) {
        throw new Error(formatRateLimitMessage('Beagle Security', startRes));
      }
      resultToken = startBody.result_token || startBody.resultToken;
      if (!startRes.ok || !resultToken) {
        throw new Error(startBody.message || `Beagle test/start failed (HTTP ${startRes.status}).`);
      }
      ctx.onProgress?.({ remoteScanId: resultToken, phase: 'submitted', note: `Beagle test started (${resultToken})` });

      if (ctx.assessmentConfig.submitOnly === true) {
        return {
          findings: [],
          totalFetched: 0,
          remoteScanId: resultToken,
          deferredRemotePoll: true,
          warnings,
        };
      }

      let pollCompleted = false;
      for (let i = 0; i < 30; i++) {
        await sleepWithAbort(4000, ctx.signal);
        const stRes = await fetchWithTimeout(
          `https://api.beaglesecurity.com/rest/v2/test/status?application_token=${encodeURIComponent(
            applicationToken
          )}&result_token=${encodeURIComponent(resultToken)}`,
          { method: 'GET', headers: authHeaders },
          12000,
          ctx.signal
        );
        if (stRes.status === 401 || stRes.status === 403) {
          throw new Error(`Beagle Security authentication failed during status polling (HTTP ${stRes.status}).`);
        }
        if (stRes.status === 429) throw new Error(formatRateLimitMessage('Beagle Security', stRes));
        if (!stRes.ok) break;
        const st = (await stRes.json().catch(() => ({}))) as { status?: string; progress?: string };
        const state = (st.progress || st.status || '').toUpperCase();
        ctx.onProgress?.({ remoteScanId: resultToken, note: `Beagle test status: ${state || 'RUNNING'}` });
        if (state === 'FINISHED' || state === 'COMPLETED') {
          pollCompleted = true;
          break;
        }
        if (state === 'FAILED' || state === 'STOPPED') {
          throw new Error(`Beagle test ended with status: ${state}`);
        }
      }
      if (!pollCompleted) {
        warnings.push(`Beagle test ${resultToken} did not complete within 120s; retrieved latest available session result.`);
      }
    }

    const resUrl = `https://api.beaglesecurity.com/rest/v2/test/result?application_token=${encodeURIComponent(
      applicationToken
    )}&result_token=${encodeURIComponent(resultToken)}`;
    const rRes = await fetchWithTimeout(resUrl, { method: 'GET', headers: authHeaders }, 20000, ctx.signal);
    if (rRes.status === 401 || rRes.status === 403) throw new Error(`Beagle Security authentication failed (HTTP ${rRes.status}).`);
    if (rRes.status === 429) throw new Error(formatRateLimitMessage('Beagle Security', rRes));
    if (!rRes.ok) throw new Error(`Beagle test/result failed (HTTP ${rRes.status}).`);
    const rBody = (await rRes.json()) as {
      result?: {
        vulnerabilities?: Array<{
          id?: string;
          title?: string;
          severity?: string;
          cvss?: number;
          description?: string;
          recommendation?: string;
          cwe?: string;
          cve?: string;
          url?: string;
        }>;
      };
    };

    const rawFindings: RawProviderFinding[] = (rBody.result?.vulnerabilities || []).map((v, idx) => ({
      ruleId: `BEAGLE-${v.id || idx}`,
      title: v.title || `Beagle Vulnerability #${idx + 1}`,
      severity: mapSeverity(v.severity),
      confidence: 'High',
      category: 'DAST',
      affectedComponent: v.url || ctx.targetUrl || `beagle-app:${applicationToken.slice(0, 8)}`,
      lineNumber: null,
      description: v.description || 'Identified by Beagle Security penetration test.',
      technicalEvidence: `Beagle Result Token: ${resultToken} · CVSS: ${v.cvss ?? 'N/A'}`,
      remediationGuidance: v.recommendation || 'Follow Beagle Security remediation guidance.',
      cveReference: v.cve || extractCve(v.description) || null,
      cweReference: v.cwe || extractCwe(v.description) || null,
    }));

    const enriched = await enrichFindingsWithIntelligence(rawFindings, ctx.signal);
    return {
      findings: enriched.findings,
      totalFetched: enriched.findings.length,
      remoteScanId: resultToken,
      deferredRemotePoll: false,
      warnings: [...warnings, ...enriched.warnings],
    };
  },
};
