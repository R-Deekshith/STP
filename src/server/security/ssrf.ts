import dns from 'node:dns/promises';
import net from 'node:net';

function isPrivateOrBlockedIPv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrBlockedIPv6(ip: string): boolean {
  const normalized = ip.toLowerCase();
  if (normalized === '::' || normalized === '::1') return true;
  if (normalized.startsWith('fe80:') || normalized.startsWith('fe80')) return true; // link-local
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA fc00::/7
  if (normalized.startsWith('::ffff:')) {
    const v4 = normalized.slice(7);
    if (net.isIPv4(v4)) {
      return isPrivateOrBlockedIPv4(v4);
    }
  }
  return false;
}

export function isBlockedIp(ip: string): boolean {
  if (net.isIPv4(ip)) return isPrivateOrBlockedIPv4(ip);
  if (net.isIPv6(ip)) return isPrivateOrBlockedIPv6(ip);
  return true;
}

export async function validateSafeRemoteTarget(
  rawTarget: string,
  allowedTargets: string[] = []
): Promise<{ hostname: string; port: number; resolvedIp: string; protocol: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawTarget.includes('://') ? rawTarget : `https://${rawTarget}`);
  } catch {
    throw new Error('Target must be a valid hostname or https:// URL.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Only http: and https: protocols are permitted.');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error('Loopback and internal hostnames are blocked by SSRF policy.');
  }

  // Enforce explicit project target allowlist
  const normalizedAllowlist = allowedTargets
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean)
    .map((t) => {
      try {
        return new URL(t.includes('://') ? t : `https://${t}`).hostname.toLowerCase();
      } catch {
        return t;
      }
    });

  if (normalizedAllowlist.length === 0 || !normalizedAllowlist.includes(hostname)) {
    throw new Error(`Target hostname "${hostname}" is not in the project's approved target allowlist.`);
  }

  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) {
      throw new Error('Private, loopback, and metadata IP ranges are blocked by SSRF policy.');
    }
    const port = parsed.port ? Number.parseInt(parsed.port, 10) : parsed.protocol === 'https:' ? 443 : 80;
    return { hostname, port, resolvedIp: hostname, protocol: parsed.protocol };
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(hostname, { all: true });
  } catch {
    throw new Error(`DNS resolution failed for target "${hostname}".`);
  }

  if (!records.length) {
    throw new Error(`No DNS records found for target "${hostname}".`);
  }

  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      throw new Error(`Target "${hostname}" resolves to a blocked internal/private IP address (${rec.address}).`);
    }
  }

  const port = parsed.port ? Number.parseInt(parsed.port, 10) : parsed.protocol === 'https:' ? 443 : 80;
  if (!Number.isFinite(port) || port < 1 || port > 65535) {
    throw new Error('Invalid target port.');
  }

  return {
    hostname,
    port,
    resolvedIp: records[0].address,
    protocol: parsed.protocol,
  };
}

export function assertSafeProjectUrl(rawUrl: string, fieldLabel = 'URL'): string {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${fieldLabel} must be a valid http:// or https:// URL.`);
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`${fieldLabel} must use http: or https: scheme.`);
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    throw new Error(`${fieldLabel} hostname "${hostname || 'empty'}" is blocked by SSRF policy.`);
  }

  if (net.isIP(hostname) && isBlockedIp(hostname)) {
    throw new Error(`${fieldLabel} targets a private, loopback, or metadata IP blocked by SSRF policy.`);
  }

  return parsed.toString();
}

