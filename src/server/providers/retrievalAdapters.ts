import { extractCve, extractCwe, fetchWithTimeout, formatRateLimitMessage, mapSeverity } from './httpUtils.ts';
import { enrichFindingsWithIntelligence } from './intelligenceAdapters.ts';
import type { ProviderAdapter, RawProviderFinding } from './types.ts';

export const snykAdapter: ProviderAdapter = {
  id: 'snyk',
  name: 'Snyk Cloud (Findings Retrieval)',
  category: 'SCA',
  secondaryCategories: ['SAST', 'Container Security', 'IaC Security'],
  description:
    'Retrieves existing Snyk Open Source & Code issues from api.snyk.io REST API. Does not execute scans inside STP (scans run in Snyk CLI/CI or Snyk SCM).',
  integrationMethod: 'Findings Sync API',
  capabilityMode: 'finding_retrieval',
  authMethod: 'Snyk API Token (Authorization: token header + Org ID)',
  requiresToken: true,
  supportedInputs: ['Snyk Organization ID / Slug'],
  pricingQuotaNotes: 'Free tier ($0, no card): API access included up to monthly Free test caps; rate limit ~1,620 req/min. Team/Enterprise required for higher org limits.',
  supportedProjectTypes: ['Source Code', 'Web Application', 'API', 'Container', 'Infrastructure'],
  supportedOutputFormats: ['Snyk JSON:API'],
  documentationUrl: 'https://apidocs.snyk.io/',
  setupHint: 'Create a Snyk API Token in Account Settings and enter your Organization UUID.',
  async validateConnection(token, config) {
    if (!token.trim()) {
      return { valid: false, status: 'Authentication failed', message: 'Snyk API token is required.' };
    }
    const res = await fetchWithTimeout('https://api.snyk.io/rest/orgs?version=2024-10-15&limit=10', {
      headers: { Authorization: `token ${token.trim()}`, Accept: 'application/vnd.api+json' },
    });
    if (res.status === 401) return { valid: false, status: 'Authentication failed', message: 'Snyk rejected the API token (HTTP 401).' };
    if (res.status === 403) return { valid: false, status: 'Insufficient permissions', message: 'Token lacks permission to list Snyk organizations (HTTP 403).' };
    if (res.status === 429) return { valid: false, status: 'Rate limited', message: 'Snyk API rate limit exceeded (HTTP 429).' };
    if (!res.ok) return { valid: false, status: 'Unavailable', message: `Snyk API returned HTTP ${res.status}.` };

    const data = (await res.json()) as { data?: Array<{ id: string; attributes?: { name?: string; slug?: string } }> };
    const orgs = data.data || [];
    if (config.organization) {
      const match = orgs.find((o) => o.id === config.organization || o.attributes?.slug === config.organization);
      if (!match) {
        return { valid: false, status: 'Insufficient permissions', message: `Organization "${config.organization}" not accessible with this token.` };
      }
      return { valid: true, status: 'Connected', message: `Authenticated to Snyk organization "${match.attributes?.name || match.id}".`, discoveredOrg: match.id, version: 'REST 2024-10-15' };
    }
    return { valid: true, status: 'Connected', message: `Authenticated to Snyk (${orgs.length} org(s) accessible).`, discoveredOrg: orgs[0]?.id, version: 'REST 2024-10-15' };
  },
  async execute(ctx) {
    if (!ctx.token) throw new Error('Snyk API token is required.');
    const orgId = ctx.providerConfig.organization?.trim();
    if (!orgId) throw new Error('Snyk Organization ID is required to retrieve issues.');

    const rawFindings: RawProviderFinding[] = [];
    let nextUrl: string | null = `https://api.snyk.io/rest/orgs/${encodeURIComponent(orgId)}/issues?version=2024-10-15&limit=50`;
    let page = 0;

    while (nextUrl && page < 5) {
      page += 1;
      const res = await fetchWithTimeout(
        nextUrl,
        { headers: { Authorization: `token ${ctx.token.trim()}`, Accept: 'application/vnd.api+json' } },
        15000,
        ctx.signal
      );
      if (res.status === 401) throw new Error('Snyk authentication failed (HTTP 401).');
      if (res.status === 403) throw new Error('Snyk token lacks org.issue.read permission (HTTP 403).');
      if (res.status === 429) throw new Error(formatRateLimitMessage('Snyk', res));
      if (!res.ok) throw new Error(`Snyk API error: HTTP ${res.status}`);

      const body = (await res.json()) as {
        data?: Array<{
          id: string;
          attributes?: {
            title?: string;
            effective_severity_level?: string;
            type?: string;
            status?: string;
            description?: string;
            problems?: Array<{ id?: string }>;
          };
        }>;
        links?: { next?: string };
      };

      for (const issue of body.data || []) {
        const attrs = issue.attributes || {};
        const cve = attrs.problems?.find((p) => p.id?.startsWith('CVE-'))?.id ?? null;
        const cwe = attrs.problems?.find((p) => p.id?.startsWith('CWE-'))?.id ?? null;
        rawFindings.push({
          ruleId: `SNYK-${issue.id}`,
          title: attrs.title || `Snyk Issue ${issue.id}`,
          severity: mapSeverity(attrs.effective_severity_level),
          confidence: 'High',
          category: attrs.type === 'code' ? 'SAST' : 'SCA',
          affectedComponent: `snyk-org:${orgId} / ${issue.id}`,
          lineNumber: null,
          description: attrs.description || attrs.title || 'Retrieved from Snyk Cloud Issues API.',
          technicalEvidence: `Snyk Issue ID: ${issue.id} · Status: ${attrs.status || 'open'}`,
          remediationGuidance: 'Review package upgrade or code fix guidance inside Snyk.',
          cveReference: cve,
          cweReference: cwe,
        });
      }

      nextUrl = body.links?.next
        ? body.links.next.startsWith('http')
          ? body.links.next
          : `https://api.snyk.io${body.links.next}`
        : null;
    }

    const enriched = await enrichFindingsWithIntelligence(rawFindings, ctx.signal);
    return { findings: enriched.findings, totalFetched: enriched.findings.length, warnings: enriched.warnings };
  },
};

export const semgrepAdapter: ProviderAdapter = {
  id: 'semgrep',
  name: 'Semgrep AppSec Platform (Findings Retrieval)',
  category: 'SAST',
  secondaryCategories: ['SCA', 'Secret Detection'],
  description:
    'Retrieves existing Code, Supply Chain, and Secrets findings from Semgrep AppSec Platform API v1. Does not run local Semgrep CLI scans.',
  integrationMethod: 'Findings Sync API',
  capabilityMode: 'finding_retrieval',
  authMethod: 'Web API Bearer Token (Authorization: Bearer <token>)',
  requiresToken: true,
  supportedInputs: ['Semgrep Deployment Slug (auto-discovered via /api/v1/deployments)'],
  pricingQuotaNotes: 'Semgrep Web API v1 (/deployments/{slug}/findings) requires a Team or Enterprise tier deployment.',
  supportedProjectTypes: ['Source Code', 'Web Application', 'API', 'Infrastructure'],
  supportedOutputFormats: ['Semgrep JSON'],
  documentationUrl: 'https://semgrep.dev/api/v1/docs/',
  setupHint: 'Create a Web API token in Semgrep Cloud Platform -> Settings -> Tokens.',
  async validateConnection(token, config) {
    if (!token.trim()) {
      return { valid: false, status: 'Authentication failed', message: 'Semgrep Web API token is required.' };
    }
    const res = await fetchWithTimeout('https://semgrep.dev/api/v1/deployments', {
      headers: { Authorization: `Bearer ${token.trim()}`, Accept: 'application/json' },
    });
    if (res.status === 401) return { valid: false, status: 'Authentication failed', message: 'Semgrep rejected the Bearer token (HTTP 401).' };
    if (res.status === 403) return { valid: false, status: 'Insufficient permissions', message: 'Semgrep token lacks Web API scope (HTTP 403).' };
    if (res.status === 429) return { valid: false, status: 'Rate limited', message: 'Semgrep API rate limit exceeded (HTTP 429).' };
    if (!res.ok) return { valid: false, status: 'Unavailable', message: `Semgrep API returned HTTP ${res.status}.` };

    const body = (await res.json()) as { deployments?: Array<{ slug?: string; name?: string }> };
    const deps = body.deployments || [];
    const slug = config.deploymentSlug?.trim() || config.organization?.trim() || deps[0]?.slug;
    return {
      valid: true,
      status: 'Connected',
      message: `Authenticated to Semgrep (${deps.length} deployment(s)${slug ? `, slug: ${slug}` : ''}).`,
      discoveredOrg: slug,
      version: 'API v1',
    };
  },
  async execute(ctx) {
    if (!ctx.token) throw new Error('Semgrep Web API token is required.');
    const headers = { Authorization: `Bearer ${ctx.token.trim()}`, Accept: 'application/json' };

    let slug = ctx.providerConfig.deploymentSlug?.trim() || ctx.providerConfig.organization?.trim();
    if (!slug) {
      const depRes = await fetchWithTimeout('https://semgrep.dev/api/v1/deployments', { headers }, 12000, ctx.signal);
      if (depRes.ok) {
        const depBody = (await depRes.json()) as { deployments?: Array<{ slug?: string }> };
        slug = depBody.deployments?.[0]?.slug;
      }
    }
    if (!slug) throw new Error('Semgrep Deployment Slug is required.');

    const fRes = await fetchWithTimeout(
      `https://semgrep.dev/api/v1/deployments/${encodeURIComponent(slug)}/findings?page_size=100`,
      { headers },
      15000,
      ctx.signal
    );
    if (fRes.status === 401) throw new Error('Semgrep authentication failed (HTTP 401).');
    if (fRes.status === 402 || fRes.status === 403) {
      throw new Error(`Semgrep token lacks findings read scope or Team/Enterprise tier (HTTP ${fRes.status}).`);
    }
    if (fRes.status === 429) throw new Error(formatRateLimitMessage('Semgrep', fRes));
    if (!fRes.ok) throw new Error(`Semgrep findings API error: HTTP ${fRes.status}`);

    const body = (await fRes.json()) as {
      findings?: Array<{
        id: number | string;
        rule_name?: string;
        rule_message?: string;
        severity?: string;
        confidence?: string;
        finding_type?: string;
        repository?: { name?: string };
        location?: { file_path?: string; line?: number };
        categories?: string[];
        vulnerability_identifier?: string;
      }>;
    };

    const rawFindings: RawProviderFinding[] = (body.findings || []).map((f) => ({
      ruleId: f.rule_name || `SEMGREP-${f.id}`,
      title: f.rule_message || f.rule_name || `Semgrep Finding #${f.id}`,
      severity: mapSeverity(f.severity),
      confidence: f.confidence === 'low' ? 'Low' : f.confidence === 'medium' ? 'Medium' : 'High',
      category: f.finding_type === 'sca' ? 'SCA' : f.finding_type === 'secrets' ? 'Secret Detection' : 'SAST',
      affectedComponent: f.location?.file_path || f.repository?.name || slug,
      lineNumber: f.location?.line ?? null,
      description: f.rule_message || `Retrieved from Semgrep deployment "${slug}".`,
      technicalEvidence: `Semgrep Finding #${f.id} · Rule: ${f.rule_name || 'N/A'} · Repo: ${f.repository?.name || 'N/A'}`,
      remediationGuidance: `Follow Semgrep rule guidance for ${f.rule_name || f.id}.`,
      cveReference: extractCve(f.vulnerability_identifier) || extractCve(f.rule_message) || null,
      cweReference: extractCwe(f.categories?.join(' ')) || null,
    }));

    const enriched = await enrichFindingsWithIntelligence(rawFindings, ctx.signal);
    return { findings: enriched.findings, totalFetched: enriched.findings.length, warnings: enriched.warnings };
  },
};

export const sonarcloudAdapter: ProviderAdapter = {
  id: 'sonarcloud',
  name: 'SonarQube Cloud (Findings Retrieval)',
  category: 'SAST',
  secondaryCategories: ['IaC Security'],
  description:
    'Retrieves existing vulnerabilities and security bugs from sonarcloud.io REST API. Analysis itself executes in CI/CD or SonarQube Cloud autoscan.',
  integrationMethod: 'Findings Sync API',
  capabilityMode: 'finding_retrieval',
  authMethod: 'User Token (HTTP Basic Auth)',
  requiresToken: true,
  supportedInputs: ['SonarQube Cloud Organization & Project Key'],
  pricingQuotaNotes: 'Free for public open-source repositories; paid plans for private repositories.',
  supportedProjectTypes: ['Source Code', 'Web Application', 'API', 'Infrastructure'],
  supportedOutputFormats: ['SonarCloud JSON'],
  documentationUrl: 'https://sonarcloud.io/web_api/api/issues',
  setupHint: 'Generate a token in SonarQube Cloud My Account -> Security and enter Project Key.',
  async validateConnection(token, config) {
    if (!token.trim()) {
      return { valid: false, status: 'Authentication failed', message: 'SonarCloud token is required.' };
    }
    const basic = Buffer.from(`${token.trim()}:`).toString('base64');
    const authRes = await fetchWithTimeout('https://sonarcloud.io/api/authentication/validate', {
      headers: { Authorization: `Basic ${basic}` },
    });
    if (!authRes.ok) {
      return { valid: false, status: 'Authentication failed', message: `SonarCloud returned HTTP ${authRes.status}.` };
    }
    const authBody = (await authRes.json()) as { valid?: boolean };
    if (!authBody.valid) {
      return { valid: false, status: 'Authentication failed', message: 'SonarCloud token validation returned valid: false.' };
    }

    if (config.projectKey) {
      const projUrl = `https://sonarcloud.io/api/issues/search?componentKeys=${encodeURIComponent(config.projectKey)}&ps=1${
        config.organization ? `&organization=${encodeURIComponent(config.organization)}` : ''
      }`;
      const projRes = await fetchWithTimeout(projUrl, { headers: { Authorization: `Basic ${basic}` } });
      if (projRes.status === 403) {
        return { valid: false, status: 'Insufficient permissions', message: `Token lacks Browse permission on "${config.projectKey}".` };
      }
      if (!projRes.ok) {
        return { valid: false, status: 'Insufficient permissions', message: `Project lookup failed (HTTP ${projRes.status}).` };
      }
    }

    return { valid: true, status: 'Connected', message: 'SonarQube Cloud token verified.', version: 'Web API' };
  },
  async execute(ctx) {
    if (!ctx.token) throw new Error('SonarCloud token is required.');
    const projectKey = ctx.providerConfig.projectKey?.trim();
    if (!projectKey) throw new Error('SonarCloud Project Key is required to retrieve issues.');

    const basic = Buffer.from(`${ctx.token.trim()}:`).toString('base64');
    const rawFindings: RawProviderFinding[] = [];

    for (let page = 1; page <= 5; page++) {
      const params = new URLSearchParams({
        componentKeys: projectKey,
        types: 'VULNERABILITY,BUG',
        resolved: 'false',
        ps: '100',
        p: String(page),
      });
      if (ctx.providerConfig.organization?.trim()) {
        params.set('organization', ctx.providerConfig.organization.trim());
      }
      const res = await fetchWithTimeout(
        `https://sonarcloud.io/api/issues/search?${params.toString()}`,
        { headers: { Authorization: `Basic ${basic}` } },
        15000,
        ctx.signal
      );
      if (res.status === 401) throw new Error('SonarCloud authentication failed (HTTP 401).');
      if (res.status === 403) throw new Error('SonarCloud token lacks Browse permission (HTTP 403).');
      if (res.status === 429) throw new Error(formatRateLimitMessage('SonarQube Cloud', res));
      if (!res.ok) throw new Error(`SonarCloud API error: HTTP ${res.status}`);

      const body = (await res.json()) as {
        total?: number;
        issues?: Array<{ key: string; rule: string; severity: string; component: string; line?: number; message: string; type: string }>;
      };
      const issues = body.issues || [];
      for (const issue of issues) {
        rawFindings.push({
          ruleId: issue.rule,
          title: issue.message || issue.rule,
          severity: mapSeverity(issue.severity),
          confidence: 'High',
          category: 'SAST',
          affectedComponent: issue.component,
          lineNumber: issue.line ?? null,
          description: `SonarQube Cloud ${issue.type}: ${issue.message}`,
          technicalEvidence: `SonarCloud Key: ${issue.key} · Rule: ${issue.rule}`,
          remediationGuidance: `Follow SonarQube Cloud rule remediation guidance for ${issue.rule}.`,
        });
      }
      if (issues.length < 100 || rawFindings.length >= (body.total ?? 0)) break;
    }

    return { findings: rawFindings, totalFetched: rawFindings.length, warnings: [] };
  },
};

async function exchangeStackHawkJwt(apiKey: string, signal?: AbortSignal): Promise<{ token: string; status: number }> {
  const res = await fetchWithTimeout(
    'https://api.stackhawk.com/api/v1/auth/login',
    { headers: { 'X-ApiKey': apiKey.trim(), Accept: 'application/json' } },
    12000,
    signal
  );
  if (!res.ok) return { token: '', status: res.status };
  const body = (await res.json().catch(() => ({}))) as { token?: string };
  return { token: body.token || '', status: res.status };
}

export const stackhawkAdapter: ProviderAdapter = {
  id: 'stackhawk',
  name: 'StackHawk DAST (Findings Retrieval)',
  category: 'DAST',
  secondaryCategories: ['API Security'],
  description:
    'Authenticates via StackHawk /api/v1/auth/login (X-ApiKey -> 30-min JWT) and retrieves existing HawkScan DAST scan alerts and URIs. Does not initiate remote scans.',
  integrationMethod: 'Findings Sync API',
  capabilityMode: 'finding_retrieval',
  authMethod: 'API Key exchanged for 30-min JWT (X-ApiKey header)',
  requiresToken: true,
  supportedInputs: ['StackHawk Organization ID (from completed HawkScan CI/CLI runs)'],
  pricingQuotaNotes: 'StackHawk requires an API-enabled organization plan and support enablement for API access; availability is not established for the free tier. JWT expires every 30 minutes.',
  supportedProjectTypes: ['Web Application', 'API'],
  supportedOutputFormats: ['StackHawk JSON'],
  documentationUrl: 'https://docs.stackhawk.com/apidocs.html',
  setupHint: 'Create an API key in StackHawk Settings -> API Keys and optionally specify your Organization ID.',
  async validateConnection(token) {
    if (!token.trim()) {
      return { valid: false, status: 'Authentication failed', message: 'StackHawk API Key is required.' };
    }
    const login = await exchangeStackHawkJwt(token);
    if (login.status === 401 || login.status === 403 || !login.token) {
      return {
        valid: false,
        status: login.status === 403 ? 'Insufficient permissions' : 'Authentication failed',
        message: `StackHawk login failed (HTTP ${login.status}).`,
      };
    }

    const userRes = await fetchWithTimeout('https://api.stackhawk.com/api/v1/user', {
      headers: { Authorization: `Bearer ${login.token}`, Accept: 'application/json' },
    });
    if (!userRes.ok) {
      return { valid: true, status: 'Connected', message: 'StackHawk JWT issued successfully.', version: 'API v1' };
    }
    const userBody = (await userRes.json()) as {
      user?: { external?: { organizations?: Array<{ organization?: { id?: string; name?: string } }> } };
    };
    const org = userBody.user?.external?.organizations?.[0]?.organization;
    return {
      valid: true,
      status: 'Connected',
      message: `Authenticated to StackHawk${org?.name ? ` (${org.name})` : ''}.`,
      discoveredOrg: org?.id,
      version: 'API v1',
    };
  },
  async execute(ctx) {
    if (!ctx.token) throw new Error('StackHawk API Key is required.');
    const login = await exchangeStackHawkJwt(ctx.token, ctx.signal);
    if (!login.token) {
      throw new Error(`StackHawk login failed (HTTP ${login.status}).`);
    }
    const headers = { Authorization: `Bearer ${login.token}`, Accept: 'application/json' };
    let orgId = ctx.providerConfig.organization?.trim();
    if (!orgId) {
      const uRes = await fetchWithTimeout('https://api.stackhawk.com/api/v1/user', { headers }, 10000, ctx.signal);
      if (uRes.ok) {
        const u = (await uRes.json()) as {
          user?: { external?: { organizations?: Array<{ organization?: { id?: string } }> } };
        };
        orgId = u.user?.external?.organizations?.[0]?.organization?.id;
      }
    }
    if (!orgId) throw new Error('StackHawk Organization ID is required.');

    const scansRes = await fetchWithTimeout(
      `https://api.stackhawk.com/api/v1/scan/${encodeURIComponent(orgId)}?pageSize=10`,
      { headers },
      15000,
      ctx.signal
    );
    if (scansRes.status === 401 || scansRes.status === 403) {
      throw new Error(`StackHawk authorization failed while listing scans (HTTP ${scansRes.status}).`);
    }
    if (scansRes.status === 429) throw new Error(formatRateLimitMessage('StackHawk', scansRes));
    if (!scansRes.ok) throw new Error(`StackHawk scans list failed (HTTP ${scansRes.status}).`);
    const scansBody = (await scansRes.json()) as {
      applicationScanResults?: Array<{ scan?: { id?: string; applicationName?: string; env?: string } }>;
    };

    const latestScan = scansBody.applicationScanResults?.[0]?.scan;
    if (!latestScan?.id) {
      return { findings: [], totalFetched: 0, warnings: ['No completed HawkScan runs found in this StackHawk organization.'] };
    }

    const alertsRes = await fetchWithTimeout(
      `https://api.stackhawk.com/api/v1/scan/${encodeURIComponent(latestScan.id)}/alerts?pageSize=50`,
      { headers },
      15000,
      ctx.signal
    );
    if (alertsRes.status === 401 || alertsRes.status === 403) {
      throw new Error(`StackHawk authorization failed while fetching alerts (HTTP ${alertsRes.status}).`);
    }
    if (alertsRes.status === 429) throw new Error(formatRateLimitMessage('StackHawk', alertsRes));
    if (!alertsRes.ok) throw new Error(`StackHawk alerts fetch failed (HTTP ${alertsRes.status}).`);
    const alertsBody = (await alertsRes.json()) as {
      alerts?: Array<{
        pluginId?: string;
        name?: string;
        severity?: string;
        description?: string;
        remediation?: string;
        cweId?: string;
        uriCount?: number;
      }>;
    };

    const rawFindings: RawProviderFinding[] = (alertsBody.alerts || []).map((a, idx) => ({
      ruleId: `SH-${a.pluginId || idx}`,
      title: a.name || `StackHawk Alert ${a.pluginId}`,
      severity: mapSeverity(a.severity),
      confidence: 'High',
      category: 'DAST',
      affectedComponent: `${latestScan.applicationName || 'HawkScan'} (${latestScan.env || 'env'})`,
      lineNumber: null,
      description: a.description || 'Retrieved from StackHawk DAST API.',
      technicalEvidence: `Scan ID: ${latestScan.id} · Plugin: ${a.pluginId} · Affected URIs: ${a.uriCount ?? 1}`,
      remediationGuidance: a.remediation || 'Review validation curl command and fix details in StackHawk.',
      cweReference: a.cweId ? `CWE-${String(a.cweId).replace(/^CWE-/i, '')}` : null,
    }));

    return { findings: rawFindings, totalFetched: rawFindings.length, warnings: [] };
  },
};

export const githubAdapter: ProviderAdapter = {
  id: 'github',
  name: 'GitHub Security APIs (Findings Retrieval)',
  category: 'SAST',
  secondaryCategories: ['SCA', 'Secret Detection'],
  description:
    'Retrieves existing Code Scanning (CodeQL), Dependabot vulnerability alerts, and Secret Scanning alerts via GitHub REST API. Does not execute scans.',
  integrationMethod: 'Findings Sync API',
  capabilityMode: 'finding_retrieval',
  authMethod: 'GitHub Personal Access Token (Bearer)',
  requiresToken: true,
  supportedInputs: ['Repository Owner & Repository Name'],
  pricingQuotaNotes:
    'Free on public repos. Code Scanning & Secret Scanning on private repos require GitHub Advanced Security. 5,000 req/hr PAT primary limit; 100 concurrent requests secondary rate limit (HTTP 403/429 with Retry-After).',
  supportedProjectTypes: ['Source Code', 'Web Application', 'API', 'Infrastructure', 'Container'],
  supportedOutputFormats: ['GitHub Alerts JSON'],
  documentationUrl: 'https://docs.github.com/en/rest/code-scanning',
  setupHint: 'Use a PAT with security_events / Dependabot alerts: Read / Secret scanning alerts: Read scopes and set Repo Owner & Repo Name.',
  async validateConnection(token, config) {
    if (!token.trim()) {
      return { valid: false, status: 'Authentication failed', message: 'GitHub Personal Access Token is required.' };
    }
    const headers = {
      Authorization: `Bearer ${token.trim()}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'STP-Security-Testing-Platform',
    };
    const isGitHubRateLimited = (res: Response) =>
      res.status === 429 ||
      (res.status === 403 &&
        (res.headers.get('x-ratelimit-remaining') === '0' || Boolean(res.headers.get('retry-after'))));

    const userRes = await fetchWithTimeout('https://api.github.com/user', { headers }, 10000);
    if (userRes.status === 401) {
      return { valid: false, status: 'Authentication failed', message: 'GitHub rejected the token (HTTP 401).' };
    }
    if (isGitHubRateLimited(userRes)) {
      return { valid: false, status: 'Rate limited', message: formatRateLimitMessage('GitHub', userRes) };
    }
    if (!userRes.ok) {
      return { valid: false, status: 'Authentication failed', message: `GitHub API returned HTTP ${userRes.status}.` };
    }

    const owner = config.repoOwner?.trim();
    const repo = config.repoName?.trim();
    if (!owner || !repo) {
      return { valid: false, status: 'Insufficient permissions', message: 'Repository Owner and Name are required to access repo security alerts.' };
    }

    const repoRes = await fetchWithTimeout(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
      { headers },
      8000
    );
    if (repoRes.status === 404) {
      return {
        valid: false,
        status: 'Insufficient permissions',
        message: `Repository "${owner}/${repo}" was not found or your token lacks access to it (HTTP 404).`,
      };
    }
    if (isGitHubRateLimited(repoRes)) {
      return { valid: false, status: 'Rate limited', message: formatRateLimitMessage('GitHub', repoRes) };
    }
    if (!repoRes.ok) {
      return {
        valid: false,
        status: 'Insufficient permissions',
        message: `Unable to read repository "${owner}/${repo}" metadata (HTTP ${repoRes.status}).`,
      };
    }
    const repoMeta = (await repoRes.json().catch(() => ({}))) as { private?: boolean };

    const checks = await Promise.all([
      fetchWithTimeout(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/code-scanning/alerts?per_page=1`, { headers }, 8000),
      fetchWithTimeout(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/dependabot/alerts?per_page=1`, { headers }, 8000),
      fetchWithTimeout(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/secret-scanning/alerts?per_page=1`, { headers }, 8000),
    ]);

    const rateLimited = checks.find(isGitHubRateLimited);
    if (rateLimited) {
      return { valid: false, status: 'Rate limited', message: formatRateLimitMessage('GitHub', rateLimited) };
    }

    const anyOk = checks.some((r) => r.ok);
    if (!anyOk) {
      const visibilityNote = repoMeta.private
        ? 'Private repos require GitHub Advanced Security for Code/Secret Scanning.'
        : 'For public repos, enable Dependabot/Code Scanning/Secret Scanning in Repo Settings -> Code security and ensure PAT has public_repo/security_events (or Fine-Grained Read alert scopes).';
      return {
        valid: false,
        status: 'Insufficient permissions',
        message: `Repository "${owner}/${repo}" exists, but none of Code Scanning, Dependabot, or Secret Scanning alert APIs returned access (HTTP ${checks
          .map((c) => c.status)
          .join('/')}). ${visibilityNote}`,
      };
    }

    const enabledFeatures = ['Code Scanning', 'Dependabot', 'Secret Scanning'].filter((_, idx) => checks[idx].ok);
    return {
      valid: true,
      status: 'Connected',
      message: `Verified GitHub Security access for ${owner}/${repo}: ${enabledFeatures.join(', ')}.`,
      version: 'REST 2022-11-28',
    };
  },
  async execute(ctx) {
    if (!ctx.token) throw new Error('GitHub PAT is required.');
    const owner = ctx.providerConfig.repoOwner?.trim();
    const repo = ctx.providerConfig.repoName?.trim();
    if (!owner || !repo) throw new Error('GitHub repository owner and name are required.');

    const headers = {
      Authorization: `Bearer ${ctx.token.trim()}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'STP-Security-Testing-Platform',
    };
    const rawFindings: RawProviderFinding[] = [];
    const warnings: string[] = [];

    const checkRateLimit = (res: Response) => {
      if (
        res.status === 429 ||
        (res.status === 403 &&
          (res.headers.get('x-ratelimit-remaining') === '0' || Boolean(res.headers.get('retry-after'))))
      ) {
        throw new Error(formatRateLimitMessage('GitHub', res));
      }
      if (res.status === 401) {
        throw new Error('GitHub authentication failed (HTTP 401).');
      }
    };

    // 1. Code Scanning Alerts
    const csRes = await fetchWithTimeout(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/code-scanning/alerts?state=open&per_page=50`,
      { headers },
      15000,
      ctx.signal
    );
    checkRateLimit(csRes);
    if (csRes.ok) {
      const alerts = (await csRes.json()) as Array<{
        number: number;
        rule?: { id?: string; description?: string; security_severity_level?: string; severity?: string; tags?: string[] };
        most_recent_instance?: { location?: { path?: string; start_line?: number } };
        tool?: { name?: string };
        html_url?: string;
      }>;
      for (const a of alerts) {
        const cweTag = a.rule?.tags?.find((t) => t.startsWith('external/cwe/cwe-'));
        rawFindings.push({
          ruleId: `GH-CS-${a.rule?.id || a.number}`,
          title: a.rule?.description || `GitHub Code Scanning #${a.number}`,
          severity: mapSeverity(a.rule?.security_severity_level || a.rule?.severity),
          confidence: 'High',
          category: 'SAST',
          affectedComponent: a.most_recent_instance?.location?.path || `${owner}/${repo}`,
          lineNumber: a.most_recent_instance?.location?.start_line ?? null,
          description: `Retrieved from GitHub Code Scanning (${a.tool?.name || 'CodeQL'}).`,
          technicalEvidence: `Alert #${a.number} · ${a.html_url || ''}`,
          remediationGuidance: `Review Code Scanning alert #${a.number} in ${owner}/${repo}.`,
          cweReference: cweTag ? cweTag.replace('external/cwe/', '').toUpperCase() : null,
        });
      }
    } else {
      warnings.push(`Code Scanning alerts unavailable (HTTP ${csRes.status}).`);
    }

    // 2. Dependabot Alerts
    const dbRes = await fetchWithTimeout(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/dependabot/alerts?state=open&per_page=50`,
      { headers },
      15000,
      ctx.signal
    );
    checkRateLimit(dbRes);
    if (dbRes.ok) {
      const alerts = (await dbRes.json()) as Array<{
        number: number;
        dependency?: { package?: { name?: string; ecosystem?: string }; manifest_path?: string };
        security_advisory?: { ghsa_id?: string; cve_id?: string; summary?: string; description?: string; severity?: string; cwes?: Array<{ cwe_id?: string }> };
        security_vulnerability?: { first_patched_version?: { identifier?: string } };
      }>;
      for (const a of alerts) {
        const adv = a.security_advisory;
        const pkgName = a.dependency?.package?.name || 'package';
        rawFindings.push({
          ruleId: `GH-DEP-${adv?.ghsa_id || a.number}`,
          title: `${pkgName}: ${adv?.summary || `Dependabot Alert #${a.number}`}`,
          severity: mapSeverity(adv?.severity),
          confidence: 'High',
          category: 'SCA',
          affectedComponent: `${a.dependency?.manifest_path || 'manifest'} (${a.dependency?.package?.ecosystem || 'pkg'}:${pkgName})`,
          lineNumber: null,
          description: (adv?.description || adv?.summary || 'Dependabot dependency alert.').slice(0, 1000),
          technicalEvidence: `Dependabot Alert #${a.number} · ${adv?.ghsa_id || ''} ${adv?.cve_id || ''}`,
          remediationGuidance: a.security_vulnerability?.first_patched_version?.identifier
            ? `Upgrade ${pkgName} to version ${a.security_vulnerability.first_patched_version.identifier} or later.`
            : `Review Dependabot alert #${a.number} and update ${pkgName}.`,
          cveReference: adv?.cve_id || null,
          cweReference: adv?.cwes?.[0]?.cwe_id || null,
        });
      }
    } else {
      warnings.push(`Dependabot alerts unavailable (HTTP ${dbRes.status}).`);
    }

    // 3. Secret Scanning Alerts
    const ssRes = await fetchWithTimeout(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/secret-scanning/alerts?state=open&per_page=50`,
      { headers },
      15000,
      ctx.signal
    );
    checkRateLimit(ssRes);
    if (ssRes.ok) {
      const alerts = (await ssRes.json()) as Array<{
        number: number;
        secret_type_display_name?: string;
        secret_type?: string;
        validity?: string;
        html_url?: string;
      }>;
      for (const a of alerts) {
        rawFindings.push({
          ruleId: `GH-SEC-${a.secret_type || a.number}`,
          title: `GitHub Secret Alert #${a.number}: ${a.secret_type_display_name || a.secret_type || 'Exposed Secret'}`,
          severity: a.validity === 'active' ? 'Critical' : 'High',
          confidence: 'High',
          category: 'Secret Detection',
          affectedComponent: `${owner}/${repo}`,
          lineNumber: null,
          description: `Retrieved from GitHub Secret Scanning (${a.secret_type_display_name || a.secret_type}).`,
          technicalEvidence: `Secret Alert #${a.number} · Validity: ${a.validity || 'unknown'} · ${a.html_url || ''}`,
          remediationGuidance: 'Revoke and rotate the exposed credential immediately.',
          cweReference: 'CWE-798',
        });
      }
    } else {
      warnings.push(`Secret Scanning alerts unavailable (HTTP ${ssRes.status}).`);
    }

    const enriched = await enrichFindingsWithIntelligence(rawFindings, ctx.signal);
    return {
      findings: enriched.findings,
      totalFetched: enriched.findings.length,
      warnings: [...warnings, ...enriched.warnings],
    };
  },
};
