import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import type { AppSettings } from '../src/types.ts';
import { getSupabaseConfig, getSuperAdminEmail, isSupabaseConfigured } from './config.ts';

let cachedClient: SupabaseClient | null = null;
let superAdminBootstrapped = false;

export function getSupabase(): SupabaseClient {
  if (!isSupabaseConfigured()) {
    throw new Error('Database service is not configured.');
  }
  if (!cachedClient) {
    const { url, serviceRoleKey } = getSupabaseConfig();
    cachedClient = createClient(url, serviceRoleKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false,
      },
      global: {
        headers: {
          'X-Client-Info': 'urlvault-server',
        },
      },
    });
  }
  return cachedClient;
}

const DEFAULT_SETTINGS: AppSettings = {
  appName: 'URLVault',
  mfaSessionMinutes: 5,
  otpExpiryMinutes: 5,
  otpResendCooldownSeconds: 60,
  sessionDurationHours: 12,
  allowCsvImport: true,
  loginMethod: 'otp_and_mfa',
};

export async function getAppSettings(): Promise<AppSettings> {
  if (!isSupabaseConfigured()) return DEFAULT_SETTINGS;
  try {
    const sb = getSupabase();
    const { data, error } = await sb.from('app_settings').select('key, value');
    if (error || !data) return DEFAULT_SETTINGS;
    const map = new Map<string, unknown>(data.map((r) => [r.key, r.value]));
    const rawLoginMethod = map.get('login_method');
    const loginMethod = rawLoginMethod === 'mfa_only' ? 'mfa_only' : 'otp_and_mfa';
    return {
      appName: typeof map.get('app_name') === 'string' ? (map.get('app_name') as string) : DEFAULT_SETTINGS.appName,
      mfaSessionMinutes: Number(map.get('mfa_session_minutes')) || DEFAULT_SETTINGS.mfaSessionMinutes,
      otpExpiryMinutes: Number(map.get('otp_expiry_minutes')) || DEFAULT_SETTINGS.otpExpiryMinutes,
      otpResendCooldownSeconds:
        Number(map.get('otp_resend_cooldown_seconds')) || DEFAULT_SETTINGS.otpResendCooldownSeconds,
      sessionDurationHours: Number(map.get('session_duration_hours')) || DEFAULT_SETTINGS.sessionDurationHours,
      allowCsvImport: map.get('allow_csv_import') !== false,
      loginMethod,
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export async function hasAnyActiveMfaUser(): Promise<boolean> {
  if (!isSupabaseConfigured()) return false;
  try {
    const sb = getSupabase();
    const { data: creds } = await sb
      .from('mfa_credentials')
      .select('user_id')
      .eq('is_enabled', true);
    if (!creds || creds.length === 0) return false;
    const userIds = creds.map((c) => c.user_id);
    const { count } = await sb
      .from('users')
      .select('id', { count: 'exact', head: true })
      .in('id', userIds)
      .eq('status', 'active');
    return (count ?? 0) > 0;
  } catch {
    return false;
  }
}

export async function ensureSuperAdminBootstrapped(): Promise<void> {
  if (superAdminBootstrapped || !isSupabaseConfigured()) return;
  const email = getSuperAdminEmail();
  if (!email) return;
  try {
    const sb = getSupabase();
    const { data: existing } = await sb
      .from('users')
      .select('id, role')
      .ilike('email', email)
      .maybeSingle();

    if (!existing) {
      await sb.from('users').insert({
        email,
        full_name: 'Super Administrator',
        role: 'super_admin',
        status: 'active',
      });
    } else if (existing.role !== 'super_admin') {
      await sb.from('users').update({ role: 'super_admin', status: 'active' }).eq('id', existing.id);
    }
    superAdminBootstrapped = true;
  } catch {
    // Will retry on next request when database schema is ready
  }
}

const SENSITIVE_METADATA_KEYS = new Set([
  'otp',
  'code',
  'secret',
  'token',
  'sessiontoken',
  'destinationurl',
  'destination_url',
  'url',
  'encryptedpayload',
  'encrypted_payload',
  'recoverycode',
  'recovery_code',
  'password',
  'key',
]);

function sanitizeAuditMetadata(metadata: Record<string, unknown> = {}): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(metadata)) {
    if (SENSITIVE_METADATA_KEYS.has(k.toLowerCase())) continue;
    if (typeof v === 'string' && v.length > 200) {
      clean[k] = v.slice(0, 200);
    } else if (
      typeof v === 'string' ||
      typeof v === 'number' ||
      typeof v === 'boolean' ||
      v === null
    ) {
      clean[k] = v;
    }
  }
  return clean;
}

export async function writeAuditLog(entry: {
  userId?: string | null;
  actorEmail?: string | null;
  action: string;
  resourceType?: string;
  resourceId?: string | null;
  result: 'success' | 'failure' | 'denied';
  metadata?: Record<string, unknown>;
  ipHash?: string | null;
}): Promise<void> {
  if (!isSupabaseConfigured()) return;
  try {
    const sb = getSupabase();
    await sb.from('audit_logs').insert({
      user_id: entry.userId ?? null,
      actor_email: entry.actorEmail ? entry.actorEmail.toLowerCase() : null,
      action: entry.action,
      resource_type: entry.resourceType ?? '',
      resource_id: entry.resourceId ?? null,
      result: entry.result,
      metadata: sanitizeAuditMetadata(entry.metadata),
      ip_hash: entry.ipHash ?? null,
    });
  } catch {
    // Audit write errors must not break safe error responses or leak details
  }
}

export async function checkRateLimit(
  key: string,
  maxRequests: number,
  windowSeconds: number
): Promise<{ allowed: boolean; remaining: number; retryAfterSeconds: number }> {
  const sb = getSupabase();
  const { data, error } = await sb.rpc('check_rate_limit', {
    p_key: key,
    p_max_requests: maxRequests,
    p_window_seconds: windowSeconds,
  });
  if (error || !data) {
    // Fail closed on security-sensitive rate limiter errors
    return { allowed: false, remaining: 0, retryAfterSeconds: 60 };
  }
  return {
    allowed: Boolean(data.allowed),
    remaining: Number(data.remaining ?? 0),
    retryAfterSeconds: Number(data.retry_after_seconds ?? 0),
  };
}

let lastCleanupAt = 0;

export async function runOpportunisticCleanup(): Promise<void> {
  const now = Date.now();
  // Bounded cleanup at most once every 10 minutes per warm instance — zero cron jobs required
  if (now - lastCleanupAt < 10 * 60 * 1000 || !isSupabaseConfigured()) return;
  lastCleanupAt = now;
  try {
    const sb = getSupabase();
    await sb.rpc('cleanup_expired_records', { p_batch_size: 100 });
  } catch {
    // Ignore cleanup errors during opportunistic maintenance
  }
}
