import fs from 'node:fs';
import {
  collectDependencies,
  extractCve,
  fetchWithTimeout,
  mapSeverity,
} from './httpUtils.ts';
import type { ProviderAdapter, RawProviderFinding } from './types.ts';

export interface EpssRecord {
  cve: string;
  epss: number;
  percentile: number;
  date: string;
}

export interface KevRecord {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
}

const CISA_KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
let cachedKevMap: Map<string, KevRecord> | null = null;
let cachedKevCatalogMeta: { version: string; count: number; fetchedAt: number } | null = null;

export async function getCisaKevCatalog(
  forceRefresh = false,
  signal?: AbortSignal
): Promise<{ map: Map<string, KevRecord>; version: string; count: number }> {
  const now = Date.now();
  if (!forceRefresh && cachedKevMap && cachedKevCatalogMeta && now - cachedKevCatalogMeta.fetchedAt < 3600_000) {
    return {
      map: cachedKevMap,
      version: cachedKevCatalogMeta.version,
      count: cachedKevCatalogMeta.count,
    };
  }

  const res = await fetchWithTimeout(CISA_KEV_URL, { headers: { Accept: 'application/json' } }, 15000, signal);
  if (!res.ok) {
    throw new Error(`CISA KEV feed returned HTTP ${res.status}.`);
  }

  const body = (await res.json()) as {
    catalogVersion?: string;
    count?: number;
    vulnerabilities?: KevRecord[];
  };
  const map = new Map<string, KevRecord>();
  for (const item of body.vulnerabilities || []) {
    if (item.cveID) {
      map.set(item.cveID.toUpperCase(), item);
    }
  }
  cachedKevMap = map;
  cachedKevCatalogMeta = {
    version: body.catalogVersion || 'live',
    count: map.size,
    fetchedAt: now,
  };
  return {
    map,
    version: cachedKevCatalogMeta.version,
    count: map.size,
  };
}

export async function lookupEpssScores(
  cves: string[],
  signal?: AbortSignal
): Promise<Map<string, EpssRecord>> {
  const unique = Array.from(new Set(cves.map((c) => c.trim().toUpperCase()).filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c))));
  const out = new Map<string, EpssRecord>();
  if (unique.length === 0) return out;

  for (let i = 0; i < unique.length; i += 80) {
    const chunk = unique.slice(i, i + 80);
    const url = `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(chunk.join(','))}`;
    const res = await fetchWithTimeout(url, { headers: { Accept: 'application/json' } }, 12000, signal);
    if (!res.ok) {
      throw new Error(`FIRST EPSS API returned HTTP ${res.status}.`);
    }
    const body = (await res.json()) as {
      data?: Array<{ cve: string; epss: string; percentile: string; date: string }>;
    };
    for (const row of body.data || []) {
      if (!row.cve) continue;
      out.set(row.cve.toUpperCase(), {
        cve: row.cve.toUpperCase(),
        epss: Number.parseFloat(row.epss),
        percentile: Number.parseFloat(row.percentile),
        date: row.date,
      });
    }
  }

  return out;
}

export async function enrichFindingsWithIntelligence(
  findings: RawProviderFinding[],
  signal?: AbortSignal
): Promise<{ findings: RawProviderFinding[]; warnings: string[] }> {
  const warnings: string[] = [];
  const cves: string[] = [];
  for (const f of findings) {
    const cve = f.cveReference || extractCve(f.ruleId) || extractCve(f.title);
    if (cve) {
      f.cveReference = cve;
      cves.push(cve);
    }
  }
  if (cves.length === 0) {
    return { findings, warnings };
  }

  let epssMap = new Map<string, EpssRecord>();
  let kevMap = new Map<string, KevRecord>();

  try {
    epssMap = await lookupEpssScores(cves, signal);
  } catch (err) {
    warnings.push(`FIRST EPSS enrichment skipped: ${err instanceof Error ? err.message : 'unavailable'}`);
  }

  try {
    const kev = await getCisaKevCatalog(false, signal);
    kevMap = kev.map;
  } catch (err) {
    warnings.push(`CISA KEV enrichment skipped: ${err instanceof Error ? err.message : 'unavailable'}`);
  }

  for (const f of findings) {
    if (!f.cveReference) continue;
    const key = f.cveReference.toUpperCase();
    const epss = epssMap.get(key);
    if (epss) {
      f.epssScore = epss.epss;
      f.epssPercentile = epss.percentile;
    }
    const kev = kevMap.get(key);
    if (kev) {
      f.isKev = true;
      f.kevDueDate = kev.dueDate;
      f.kevRansomwareUse = kev.knownRansomwareCampaignUse;
    }
  }

  return { findings, warnings };
}

export const osvAdapter: ProviderAdapter = {
  id: 'osv',
  name: 'OSV.dev Vulnerability Intelligence',
  category: 'Dependency Vulnerability Analysis',
  secondaryCategories: ['Vulnerability Intelligence', 'SCA'],
  description:
    'External vulnerability intelligence lookup (not a security scanner). Queries Google OSV.dev using exact dependency versions from Bun bun.lock, npm package-lock.json / npm-shrinkwrap.json, exact-version package.json entries, requirements.txt, and go.mod, then enriches CVEs with EPSS & CISA KEV.',
  integrationMethod: 'Public Intelligence API',
  capabilityMode: 'vuln_intelligence',
  authMethod: 'None (Public Unauthenticated API)',
  requiresToken: false,
  supportedInputs: ['Uploaded ZIP manifests and lockfiles (bun.lock, package-lock.json, npm-shrinkwrap.json, exact-version package.json, requirements.txt, go.mod)'],
  pricingQuotaNotes: 'Free public API. No API key required; batch queries up to 1,000 packages.',
  supportedProjectTypes: ['Source Code', 'Web Application', 'API', 'Infrastructure', 'Container'],
  supportedOutputFormats: ['OSV JSON'],
  documentationUrl: 'https://google.github.io/osv.dev/api/',
  setupHint: 'Public API at https://api.osv.dev/v1/querybatch (no credentials required).',
  async validateConnection() {
    try {
      const res = await fetchWithTimeout(
        'https://api.osv.dev/v1/query',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.21' }),
        },
        6000
      );
      if (res.ok) {
        return {
          valid: true,
          status: 'Connected',
          message: 'OSV.dev Public API v1 reachable.',
          version: 'OSV API v1',
        };
      }
      return {
        valid: false,
        status: 'Unavailable',
        message: `OSV.dev API returned HTTP ${res.status}.`,
        version: 'OSV API v1',
      };
    } catch (err) {
      return {
        valid: false,
        status: 'Unavailable',
        message: err instanceof Error ? err.message : 'OSV.dev API unreachable.',
        version: null,
      };
    }
  },
  async execute(ctx) {
    if (!ctx.extractDir || !fs.existsSync(ctx.extractDir)) {
      throw new Error('Upload a source ZIP containing bun.lock, package-lock.json, npm-shrinkwrap.json, package.json, requirements.txt, or go.mod to run OSV.dev vulnerability lookups.');
    }

    const deps = collectDependencies(ctx.extractDir);
    if (deps.length === 0) {
      return {
        findings: [],
        totalFetched: 0,
        warnings: [],
        skippedReason: 'No pinned dependencies found in supported manifests or lockfiles (bun.lock, package-lock.json, npm-shrinkwrap.json, exact-version package.json, requirements.txt, or go.mod).',
      };
    }

    const findings: RawProviderFinding[] = [];
    for (let i = 0; i < deps.length; i += 100) {
      const chunk = deps.slice(i, i + 100);
      const queries = chunk.map((d) => ({
        package: { name: d.name, ecosystem: d.ecosystem },
        version: d.version,
      }));
      const res = await fetchWithTimeout(
        'https://api.osv.dev/v1/querybatch',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ queries }),
        },
        15000,
        ctx.signal
      );

      if (!res.ok) {
        throw new Error(`OSV.dev querybatch failed with HTTP ${res.status}`);
      }

      const data = (await res.json()) as { results?: Array<{ vulns?: Array<{ id: string }> }> };
      const results = data.results || [];

      for (let j = 0; j < results.length; j++) {
        const dep = chunk[j];
        const vulns = results[j]?.vulns || [];
        for (const v of vulns.slice(0, 6)) {
          let details: {
            id: string;
            summary?: string;
            details?: string;
            aliases?: string[];
            database_specific?: { severity?: string; cwe_ids?: string[] };
            affected?: Array<{ ranges?: Array<{ events?: Array<{ fixed?: string }> }> }>;
          } = { id: v.id };

          try {
            const detailRes = await fetchWithTimeout(
              `https://api.osv.dev/v1/vulns/${encodeURIComponent(v.id)}`,
              {},
              8000,
              ctx.signal
            );
            if (detailRes.ok) {
              details = (await detailRes.json()) as typeof details;
            }
          } catch {
            // fallback to minimal ID
          }

          const cve = details.aliases?.find((a) => a.startsWith('CVE-')) ?? null;
          const cwe = details.database_specific?.cwe_ids?.[0] ?? 'CWE-1104';
          const fixedVersions: string[] = [];
          for (const aff of details.affected || []) {
            for (const rng of aff.ranges || []) {
              for (const ev of rng.events || []) {
                if (ev.fixed) fixedVersions.push(ev.fixed);
              }
            }
          }

          findings.push({
            ruleId: v.id,
            title: `${dep.name}@${dep.version}: ${details.summary || v.id}`,
            severity: mapSeverity(details.database_specific?.severity),
            confidence: 'High',
            category: 'Dependency Vulnerability Analysis',
            affectedComponent: `${dep.manifestFile} (${dep.ecosystem}:${dep.name}@${dep.version})`,
            lineNumber: null,
            description: (details.details || details.summary || `Known vulnerability ${v.id} affecting ${dep.name}.`).slice(0, 1000),
            technicalEvidence: `OSV Advisory ${v.id}${cve ? ` (${cve})` : ''} matched ${dep.ecosystem}/${dep.name}@${dep.version}.`,
            remediationGuidance:
              fixedVersions.length > 0
                ? `Upgrade ${dep.name} to version ${fixedVersions[0]} or later.`
                : `Review advisory ${v.id} on osv.dev and upgrade or replace ${dep.name}.`,
            cveReference: cve,
            cweReference: cwe,
          });
        }
      }
    }

    const enriched = await enrichFindingsWithIntelligence(findings, ctx.signal);
    return {
      findings: enriched.findings,
      totalFetched: enriched.findings.length,
      warnings: enriched.warnings,
    };
  },
};

export const epssAdapter: ProviderAdapter = {
  id: 'epss',
  name: 'FIRST EPSS Exploit Prediction Feed',
  category: 'Vulnerability Intelligence',
  secondaryCategories: ['Dependency Vulnerability Analysis'],
  description:
    'External vulnerability intelligence feed (not a security scanner). Queries api.first.org/data/v1/epss for exploit probability & percentile and enriches project CVEs.',
  integrationMethod: 'Public Intelligence API',
  capabilityMode: 'vuln_intelligence',
  authMethod: 'None (Public Unauthenticated API)',
  requiresToken: false,
  supportedInputs: ['CVE identifiers (e.g., CVE-2021-44228) or existing project CVE findings'],
  pricingQuotaNotes: 'Free public API operated by FIRST.org; rate-fair use applies.',
  supportedProjectTypes: ['Source Code', 'Web Application', 'API', 'Infrastructure', 'Container', 'TLS/SSL Target'],
  supportedOutputFormats: ['EPSS JSON'],
  documentationUrl: 'https://www.first.org/epss/api',
  setupHint: 'Public API at https://api.first.org/data/v1/epss (no credentials required).',
  async validateConnection() {
    try {
      const res = await fetchWithTimeout(
        'https://api.first.org/data/v1/epss?cve=CVE-2021-44228',
        { headers: { Accept: 'application/json' } },
        6000
      );
      if (res.ok) {
        return {
          valid: true,
          status: 'Connected',
          message: 'FIRST EPSS Public API v1 reachable.',
          version: 'EPSS API v1',
        };
      }
      return {
        valid: false,
        status: 'Unavailable',
        message: `FIRST EPSS API returned HTTP ${res.status}.`,
        version: 'EPSS API v1',
      };
    } catch (err) {
      return {
        valid: false,
        status: 'Unavailable',
        message: err instanceof Error ? err.message : 'FIRST EPSS API unreachable.',
        version: null,
      };
    }
  },
  async execute(ctx) {
    const rawCves = Array.isArray(ctx.assessmentConfig.cves)
      ? ctx.assessmentConfig.cves.map(String)
      : typeof ctx.assessmentConfig.cve === 'string'
      ? [ctx.assessmentConfig.cve]
      : [];
    const validCves = Array.from(
      new Set(rawCves.map((cve) => cve.trim().toUpperCase()).filter((cve) => /^CVE-\d{4}-\d{4,}$/.test(cve)))
    );
    if (validCves.length === 0) {
      return {
        findings: [],
        totalFetched: 0,
        warnings: [],
        skippedReason: 'No CVE identifiers were supplied or discovered in existing project findings. EPSS requires CVE IDs.',
      };
    }

    const scores = await lookupEpssScores(validCves, ctx.signal);
    const findings: RawProviderFinding[] = [];
    for (const [cve, rec] of scores.entries()) {
      const pct = (rec.epss * 100).toFixed(2);
      const pctl = (rec.percentile * 100).toFixed(1);
      findings.push({
        ruleId: `EPSS-${cve}`,
        title: `${cve}: EPSS Exploitation Probability ${pct}% (${pctl}th percentile)`,
        severity: rec.epss >= 0.7 ? 'Critical' : rec.epss >= 0.3 ? 'High' : rec.epss >= 0.1 ? 'Medium' : 'Low',
        confidence: 'High',
        category: 'Vulnerability Intelligence',
        affectedComponent: cve,
        lineNumber: null,
        description: `FIRST EPSS intelligence lookup for ${cve} as of ${rec.date}. Estimated 30-day exploitation probability in the wild is ${pct}% (${pctl}th percentile).`,
        technicalEvidence: `EPSS=${rec.epss} · Percentile=${rec.percentile} · Score Date=${rec.date}`,
        remediationGuidance:
          rec.epss >= 0.3
            ? `Prioritize immediate patching for ${cve} due to elevated EPSS exploitation probability (${pct}%).`
            : `Monitor and schedule remediation for ${cve} according to workspace SLA.`,
        cveReference: cve,
        epssScore: rec.epss,
        epssPercentile: rec.percentile,
      });
    }

    return { findings, totalFetched: findings.length, warnings: [] };
  },
};

export const kevAdapter: ProviderAdapter = {
  id: 'kev',
  name: 'CISA KEV Known Exploited Catalog',
  category: 'Vulnerability Intelligence',
  secondaryCategories: ['Dependency Vulnerability Analysis'],
  description:
    'External vulnerability intelligence feed (not a security scanner). Checks CVEs against the official CISA Known Exploited Vulnerabilities JSON catalog.',
  integrationMethod: 'Public Intelligence API',
  capabilityMode: 'vuln_intelligence',
  authMethod: 'None (Public Unauthenticated Feed)',
  requiresToken: false,
  supportedInputs: ['CVE identifiers or automated cross-referencing against project findings'],
  pricingQuotaNotes: 'Free US CISA public JSON catalog; cached hourly by STP.',
  supportedProjectTypes: ['Source Code', 'Web Application', 'API', 'Infrastructure', 'Container', 'TLS/SSL Target'],
  supportedOutputFormats: ['CISA KEV JSON'],
  documentationUrl: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
  setupHint: 'Public JSON feed at https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json.',
  async validateConnection() {
    try {
      const cat = await getCisaKevCatalog(false);
      return {
        valid: true,
        status: 'Connected',
        message: `CISA KEV catalog v${cat.version} loaded (${cat.count} exploited CVEs).`,
        version: `KEV v${cat.version}`,
      };
    } catch (err) {
      return {
        valid: false,
        status: 'Unavailable',
        message: err instanceof Error ? err.message : 'CISA KEV feed unreachable.',
        version: null,
      };
    }
  },
  async execute(ctx) {
    const rawCves = Array.isArray(ctx.assessmentConfig.cves)
      ? ctx.assessmentConfig.cves.map(String)
      : typeof ctx.assessmentConfig.cve === 'string'
      ? [ctx.assessmentConfig.cve]
      : [];
    const validCves = Array.from(
      new Set(rawCves.map((cve) => cve.trim().toUpperCase()).filter((cve) => /^CVE-\d{4}-\d{4,}$/.test(cve)))
    );
    if (validCves.length === 0) {
      return {
        findings: [],
        totalFetched: 0,
        warnings: [],
        skippedReason: 'No CVE identifiers were supplied or discovered in existing project findings. CISA KEV requires CVE IDs.',
      };
    }

    const cat = await getCisaKevCatalog(false, ctx.signal);
    const findings: RawProviderFinding[] = [];
    for (const rawCve of validCves) {
      const key = rawCve.trim().toUpperCase();
      const hit = cat.map.get(key);
      if (!hit) continue;
      findings.push({
        ruleId: `KEV-${hit.cveID}`,
        title: `[CISA KEV] ${hit.cveID}: ${hit.vulnerabilityName}`,
        severity: 'Critical',
        confidence: 'High',
        category: 'Vulnerability Intelligence',
        affectedComponent: `${hit.vendorProject} ${hit.product} (${hit.cveID})`,
        lineNumber: null,
        description: hit.shortDescription,
        technicalEvidence: `Listed in CISA KEV v${cat.version} · Added: ${hit.dateAdded} · Due Date: ${hit.dueDate} · Ransomware Use: ${hit.knownRansomwareCampaignUse}`,
        remediationGuidance: hit.requiredAction,
        cveReference: hit.cveID,
        isKev: true,
        kevDueDate: hit.dueDate,
        kevRansomwareUse: hit.knownRansomwareCampaignUse,
      });
    }

    const enriched = await enrichFindingsWithIntelligence(findings, ctx.signal);
    return {
      findings: enriched.findings,
      totalFetched: enriched.findings.length,
      warnings: enriched.warnings,
    };
  },
};
