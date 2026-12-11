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

function parseIpv6Hextets(ip: string): number[] | null {
  let address = ip.toLowerCase().split('%')[0];
  const dottedTail = address.match(/(\\d{1,3}(?:\\.\\d{1,3}){3})$/);
  if (dottedTail) {
    const octets = dottedTail[1].split('.').map((part) => Number.parseInt(part, 10));
    if (octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    address = address.slice(0, -dottedTail[1].length) + high + ':' + low;
  }

  const halves = address.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return null;

  const parts = [...left, ...Array(missing).fill('0'), ...right];
  if (parts.length !== 8 || parts.some((part) => !/^[0-9a-f]{1,4}$/i.test(part))) return null;
  return parts.map((part) => Number.parseInt(part, 16));
}

function isPrivateOrBlockedIPv6(ip: string): boolean {
  const h = parseIpv6Hextets(ip);
  if (!h) return true;

  const allZeroPrefix = h.slice(0, 6).every((part) => part === 0);
  if (h.every((part) => part === 0)) return true; // unspecified
  if (allZeroPrefix && h[6] === 0 && h[7] === 1) return true; // loopback
  if ((h[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((h[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local
  if ((h[0] & 0xff00) === 0xff00) return true; // multicast

  // IPv4-mapped and IPv4-compatible IPv6 addresses must inherit the IPv4 blocklist.
  const mappedV4 = h.slice(0, 5).every((part) => part === 0) && h[5] === 0xffff;
  const compatibleV4 = allZeroPrefix;
  const nat64V4 = h[0] === 0x0064 && h[1] === 0xff9b && h.slice(2, 6).every((part) => part === 0);
  if (mappedV4 || compatibleV4 || nat64V4) {
    const offset = 6;
    const v4 = [
      h[offset] >> 8,
      h[offset] & 0xff,
      h[offset + 1] >> 8,
      h[offset + 1] & 0xff,
    ].join('.');
    return isPrivateOrBlockedIPv4(v4);
  }

  if (h[0] === 0x2001 && h[1] === 0x0db8) return true; // documentation range
  if (h[0] === 0x2001 && h[1] === 0x0000) return true; // Teredo tunneling
  if (h[0] === 0x2002) return true; // 6to4 transition range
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

