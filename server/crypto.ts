import crypto from 'node:crypto';
import { getAppSecretKey, getEncryptionKey } from './config.ts';

type KeyDomain =
  | 'urlvault:otp'
  | 'urlvault:email'
  | 'urlvault:session'
  | 'urlvault:csrf'
  | 'urlvault:recovery'
  | 'urlvault:ip'
  | 'urlvault:url-hash';

/**
 * Domain-separated HKDF-SHA256 subkey derived from APP_SECRET.
 */
function deriveDomainKey(domain: KeyDomain): Buffer {
  const ikm = getAppSecretKey();
  const derived = crypto.hkdfSync(
    'sha256',
    ikm,
    Buffer.from('urlvault-kdf-v1', 'utf8'),
    Buffer.from(domain, 'utf8'),
    32
  );
  return Buffer.from(derived);
}

export function hmacHash(domain: KeyDomain, value: string): string {
  const key = deriveDomainKey(domain);
  return crypto.createHmac('sha256', key).update(value, 'utf8').digest('hex');
}

export function safeEqualHex(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function safeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Burn comparable time before returning false
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * AES-256-GCM authenticated encryption with optional Additional Authenticated Data (AAD).
 * Format: v1:<iv_b64>:<tag_b64>:<ciphertext_b64>
 */
export function encryptSecret(plaintext: string, aadContext: string): string {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aadContext) {
    cipher.setAAD(Buffer.from(aadContext, 'utf8'));
  }
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('base64')}:${tag.toString('base64')}:${encrypted.toString('base64')}`;
}

export function decryptSecret(envelope: string, aadContext: string): string {
  const parts = envelope.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Invalid encrypted payload format.');
  }
  const [, ivB64, tagB64, ctB64] = parts;
  const key = getEncryptionKey();
  const iv = Buffer.from(ivB64, 'base64');
  const tag = Buffer.from(tagB64, 'base64');
  const ct = Buffer.from(ctB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  if (aadContext) {
    decipher.setAAD(Buffer.from(aadContext, 'utf8'));
  }
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ct), decipher.final()]);
  return decrypted.toString('utf8');
}

export function generateSixDigitOtp(): string {
  const num = crypto.randomInt(0, 1_000_000);
  return num.toString().padStart(6, '0');
}

export function generateOpaqueToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function hashOtp(email: string, otp: string): string {
  return hmacHash('urlvault:otp', `${email.trim().toLowerCase()}:${otp.trim()}`);
}

export function hashEmail(email: string): string {
  return hmacHash('urlvault:email', email.trim().toLowerCase());
}

export function hashSessionToken(token: string): string {
  return hmacHash('urlvault:session', token);
}

export function hashRecoveryCode(userId: string, code: string): string {
  const normalized = code.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  return hmacHash('urlvault:recovery', `${userId}:${normalized}`);
}

export function hashIp(ip: string | undefined): string {
  return hmacHash('urlvault:ip', ip || 'unknown').slice(0, 32);
}

export function hashNormalizedUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl.trim());
  parsed.hash = '';
  const host = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname.replace(/\/+$/, '') || '/';
  const canonical = `${parsed.protocol.toLowerCase()}//${host}${parsed.port ? `:${parsed.port}` : ''}${pathname}${parsed.search}`;
  return hmacHash('urlvault:url-hash', canonical);
}

export function generateRecoveryCodes(count = 10): string[] {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    let raw = '';
    for (let j = 0; j < 8; j++) {
      raw += alphabet[crypto.randomInt(0, alphabet.length)];
    }
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4)}`);
  }
  return codes;
}

// ---------------------------------------------------------------------------
// RFC 4648 Base32 & RFC 6238 TOTP (6 digits, 30s period, HMAC-SHA1)
// Compatible with Google Authenticator, Microsoft Authenticator, Authy, 2FAS
// ---------------------------------------------------------------------------
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(input: string): Buffer {
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of clean) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20));
}

export function buildOtpAuthUri(secret: string, email: string, issuer = 'URLVault'): string {
  const label = encodeURIComponent(`${issuer}:${email}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

export function computeTotpAtStep(secret: string, step: number): string {
  const key = base32Decode(secret);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step), 0);
  const hmac = crypto.createHmac('sha1', key).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return (code % 1_000_000).toString().padStart(6, '0');
}

export function verifyTotpCode(
  secret: string,
  token: string,
  window = 1,
  nowMs = Date.now()
): { valid: boolean; step: number | null } {
  const clean = token.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return { valid: false, step: null };
  const currentStep = Math.floor(nowMs / 1000 / 30);
  for (let delta = -window; delta <= window; delta++) {
    const candidateStep = currentStep + delta;
    const expected = computeTotpAtStep(secret, candidateStep);
    if (safeEqualString(clean, expected)) {
      return { valid: true, step: candidateStep };
    }
  }
  return { valid: false, step: null };
}
