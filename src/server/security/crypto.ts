import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

let cachedEncKey: Buffer | null = null;

function getEncryptionKey(): Buffer {
  if (cachedEncKey) {
    return cachedEncKey;
  }

  const envHex = process.env.STP_ENCRYPTION_KEY?.trim();
  if (envHex && /^[0-9a-fA-F]{64}$/.test(envHex)) {
    cachedEncKey = Buffer.from(envHex, 'hex');
    return cachedEncKey;
  }

  const isServerless = Boolean(process.env.VERCEL || process.env.VERCEL_ENV);
  if (isServerless && process.env.STP_ALLOW_LOCAL_FALLBACK !== 'true') {
    throw new Error(
      'STP_ENCRYPTION_KEY (64-character hex string) must be set in Vercel environment variables so stored provider credentials remain decryptable across serverless invocations.'
    );
  }

  // Persist a local server-only 256-bit key outside the web root if env var is unset
  let keyDir = isServerless
    ? path.join(os.tmpdir(), 'stp-secrets')
    : path.resolve(process.cwd(), '.stp-secrets');

  try {
    if (!fs.existsSync(keyDir)) {
      fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    }
  } catch {
    keyDir = path.join(os.tmpdir(), 'stp-secrets');
    if (!fs.existsSync(keyDir)) {
      fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    }
  }

  const keyFile = path.join(keyDir, 'master.key');
  if (fs.existsSync(keyFile)) {
    const existing = fs.readFileSync(keyFile, 'utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(existing)) {
      cachedEncKey = Buffer.from(existing, 'hex');
      return cachedEncKey;
    }
  }

  const generated = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, generated.toString('hex'), { mode: 0o600 });
  cachedEncKey = generated;
  return cachedEncKey;
}

export function hashPassword(password: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16).toString('hex');
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, derivedKey) => {
      if (err) return reject(err);
      resolve(`${salt}:${derivedKey.toString('hex')}`);
    });
  });
}

export function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  return new Promise((resolve, reject) => {
    const parts = storedHash.split(':');
    if (parts.length !== 2) return resolve(false);
    const [salt, keyHex] = parts;
    if (!salt || !keyHex) return resolve(false);
    const keyBuf = Buffer.from(keyHex, 'hex');
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, derivedKey) => {
      if (err) return reject(err);
      if (derivedKey.length !== keyBuf.length) return resolve(false);
      resolve(crypto.timingSafeEqual(derivedKey, keyBuf));
    });
  });
}

export function generateSessionToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function generateId(prefix = ''): string {
  const id = crypto.randomUUID();
  return prefix ? `${prefix}_${id}` : id;
}

export function encryptSecret(plaintext: string): string {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64')}.${tag.toString('base64')}.${encrypted.toString('base64')}`;
}

export function decryptSecret(ciphertext: string): string {
  const parts = ciphertext.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed encrypted credential payload');
  }
  const [ivB64, tagB64, dataB64] = parts;
  const key = getEncryptionKey();
  const iv = Buffer.from(ivB64, 'base64');
  const tag = Buffer.from(tagB64, 'base64');
  const data = Buffer.from(dataB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

const SECRET_REDACTION_PATTERNS: Array<[RegExp, string]> = [
  [/gh[pousr]_[A-Za-z0-9_]{20,}/g, 'ghp_[REDACTED]'],
  [/github_pat_[A-Za-z0-9_]{20,}/g, 'github_pat_[REDACTED]'],
  [/ggat_[A-Za-z0-9_-]{16,}/g, 'ggat_[REDACTED]'],
  [/AKIA[0-9A-Z]{16}/g, 'AKIA[REDACTED]'],
  [/AIza[0-9A-Za-z\-_]{35}/g, 'AIza[REDACTED]'],
  [/sk-[A-Za-z0-9\-_]{20,}/g, 'sk-[REDACTED]'],
  [/snyk_[A-Za-z0-9\-_]{20,}/gi, 'snyk_[REDACTED]'],
  [/sqp_[A-Za-z0-9]{20,}/g, 'sqp_[REDACTED]'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, 'eyJ[REDACTED_JWT]'],
  [/\b(Bearer|JWT|Token)\s+[A-Za-z0-9\-._~+/=]{12,}/gi, '$1 [REDACTED]'],
  [/(Authorization|X-AX-KEY|X-ApiKey)\s*[:=]\s*(['"`]?)[^\s'"`\n]{8,}\2/gi, '$1=$2[REDACTED]$2'],
  [/-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----/g, '[REDACTED PRIVATE KEY BLOCK]'],
  [/(password|passwd|secret|api_key|apikey|token|authorization)\s*[:=]\s*(['"`])[^'"`\n]{6,}\2/gi, '$1=$2[REDACTED]$2'],
];

export function redactSensitiveText(input: string): string {
  let result = input;
  for (const [regex, replacement] of SECRET_REDACTION_PATTERNS) {
    result = result.replace(regex, replacement);
  }
  return result;
}

export function maskTokenSnippet(token: string): string {
  if (token.length <= 8) return '****';
  return `${token.slice(0, 4)}****${token.slice(-4)}`;
}
