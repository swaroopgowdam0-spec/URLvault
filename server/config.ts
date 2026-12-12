import crypto from 'node:crypto';

const REQUIRED_ENV_VARS = [
  'SUPABASE_URL',
  'SUPABASE_SERVICE_ROLE_KEY',
  'RESEND_API_KEY',
  'RESEND_FROM_EMAIL',
  'SUPER_ADMIN_EMAIL',
  'APP_SECRET',
  'ENCRYPTION_KEY',
] as const;

export type RequiredEnvVar = (typeof REQUIRED_ENV_VARS)[number];

const ephemeralAppSecret = crypto.randomBytes(32);

export function getMissingEnvVars(): RequiredEnvVar[] {
  const missing: RequiredEnvVar[] = [];
  for (const key of REQUIRED_ENV_VARS) {
    const val = process.env[key];
    if (!val || !val.trim() || val.trim().startsWith('your_') || val.trim() === 're_your_api_key') {
      missing.push(key);
    }
  }
  return missing;
}

export function isSupabaseConfigured(): boolean {
  const url = process.env.SUPABASE_URL?.trim() || '';
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || '';
  return (
    Boolean(url && key) &&
    url.startsWith('https://') &&
    !url.includes('your-project.supabase.co') &&
    !key.startsWith('your_')
  );
}

export function isResendConfigured(): boolean {
  const key = process.env.RESEND_API_KEY?.trim() || '';
  const from = process.env.RESEND_FROM_EMAIL?.trim() || '';
  return (
    Boolean(key && from) &&
    !key.startsWith('re_your_') &&
    !from.includes('mailer@example.com')
  );
}

export function isCryptoConfigured(): boolean {
  const appSecret = process.env.APP_SECRET?.trim() || '';
  const encKey = process.env.ENCRYPTION_KEY?.trim() || '';
  if (!appSecret || appSecret.startsWith('your_') || appSecret.length < 16) return false;
  if (!encKey || encKey.startsWith('your_')) return false;
  try {
    return Buffer.from(encKey, 'base64').length === 32;
  } catch {
    return false;
  }
}

export function getConfigIssues(): string[] {
  const issues: string[] = [];

  const supaUrl = process.env.SUPABASE_URL?.trim() || '';
  const supaKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || '';
  if (!supaUrl || supaUrl.includes('your-project.supabase.co')) {
    issues.push('SUPABASE_URL is missing.');
  } else if (!supaUrl.startsWith('https://')) {
    issues.push('SUPABASE_URL must start with https://.');
  }
  if (!supaKey || supaKey.startsWith('your_')) {
    issues.push('SUPABASE_SERVICE_ROLE_KEY is missing.');
  }

  const resendKey = process.env.RESEND_API_KEY?.trim() || '';
  const resendFrom = process.env.RESEND_FROM_EMAIL?.trim() || '';
  if (!resendKey || resendKey.startsWith('re_your_')) {
    issues.push('RESEND_API_KEY is missing.');
  }
  if (!resendFrom || resendFrom.includes('mailer@example.com')) {
    issues.push('RESEND_FROM_EMAIL is missing.');
  }

  const superAdmin = process.env.SUPER_ADMIN_EMAIL?.trim().toLowerCase() || '';
  if (!superAdmin || superAdmin === 'admin@example.com' || !superAdmin.includes('@')) {
    issues.push('SUPER_ADMIN_EMAIL must be set to a valid email address.');
  }

  const appSecret = process.env.APP_SECRET?.trim() || '';
  if (!appSecret || appSecret.startsWith('your_')) {
    issues.push('APP_SECRET is missing.');
  } else if (appSecret.length < 16) {
    issues.push(`APP_SECRET must be at least 16 characters (currently ${appSecret.length}).`);
  }

  const encKey = process.env.ENCRYPTION_KEY?.trim() || '';
  if (!encKey || encKey.startsWith('your_')) {
    issues.push('ENCRYPTION_KEY is missing.');
  } else if (encKey.startsWith('"') || encKey.startsWith("'")) {
    issues.push('ENCRYPTION_KEY appears wrapped in quotes — remove the surrounding quotes.');
  } else {
    const byteLen = Buffer.from(encKey, 'base64').length;
    if (byteLen !== 32) {
      if (/^[0-9a-fA-F]{64}$/.test(encKey)) {
        issues.push(
          'ENCRYPTION_KEY appears to be hex-encoded (64 hex chars). Provide a base64-encoded 32-byte key (generate with: openssl rand -base64 32).'
        );
      } else {
        issues.push(
          `ENCRYPTION_KEY must be a base64-encoded 32-byte key (currently decodes to ${byteLen} bytes; generate with: openssl rand -base64 32).`
        );
      }
    }
  }

  return issues;
}

export function isFullyConfigured(): boolean {
  return getMissingEnvVars().length === 0 && isSupabaseConfigured() && isResendConfigured() && isCryptoConfigured();
}

export function getSupabaseConfig(): { url: string; serviceRoleKey: string } {
  const url = process.env.SUPABASE_URL?.trim() || '';
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || '';
  if (!isSupabaseConfigured()) {
    throw new Error('Supabase configuration is missing. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.');
  }
  return { url, serviceRoleKey };
}

export function getResendConfig(): { apiKey: string; fromEmail: string } {
  const apiKey = process.env.RESEND_API_KEY?.trim() || '';
  const fromEmail = process.env.RESEND_FROM_EMAIL?.trim() || '';
  if (!isResendConfigured()) {
    throw new Error('Resend email configuration is missing. Set RESEND_API_KEY and RESEND_FROM_EMAIL.');
  }
  return { apiKey, fromEmail };
}

export function getSuperAdminEmail(): string | null {
  const email = process.env.SUPER_ADMIN_EMAIL?.trim().toLowerCase() || '';
  if (!email || email === 'admin@example.com' || !email.includes('@')) return null;
  return email;
}

export function getAppSecretKey(): Buffer {
  const raw = process.env.APP_SECRET?.trim();
  if (raw && !raw.startsWith('your_')) {
    return crypto.createHash('sha256').update(raw, 'utf8').digest();
  }
  // Ephemeral fallback solely so the process can boot in unconfigured preview environments
  return ephemeralAppSecret;
}

export function getEncryptionKey(): Buffer {
  const raw = process.env.ENCRYPTION_KEY?.trim() || '';
  if (!raw || raw.startsWith('your_')) {
    throw new Error('ENCRYPTION_KEY is missing or invalid. Provide a base64-encoded 32-byte key.');
  }
  const key = Buffer.from(raw, 'base64');
  if (key.length !== 32) {
    throw new Error('ENCRYPTION_KEY must decode to exactly 32 bytes for AES-256-GCM.');
  }
  return key;
}

export function getCookieName(isSecure: boolean): string {
  return isSecure ? '__Host-urlvault_session' : 'urlvault_session';
}
