import { Router, type Request, type Response } from 'express';
import QRCode from 'qrcode';
import crypto from 'node:crypto';
import type { CategoryRecord, TagRecord, UrlRecord } from '../src/types.ts';
import { getConfigIssues, getMissingEnvVars, isCryptoConfigured, isFullyConfigured, isResendConfigured, isSupabaseConfigured } from './config.ts';
import {
  buildOtpAuthUri,
  decryptSecret,
  encryptSecret,
  generateOpaqueToken,
  generateRecoveryCodes,
  generateSixDigitOtp,
  generateTotpSecret,
  hashEmail,
  hashNormalizedUrl,
  hashOtp,
  hashRecoveryCode,
  hashSessionToken,
  safeEqualHex,
  verifyTotpCode,
} from './crypto.ts';
import {
  checkRateLimit,
  ensureSuperAdminBootstrapped,
  getAppSettings,
  getSupabase,
  hasAnyActiveMfaUser,
  runOpportunisticCleanup,
  writeAuditLog,
} from './db.ts';
import {
  sendAccountDisabledEmail,
  sendAdminInvitationEmail,
  sendLoginOtpEmail,
  sendMfaEnrolledEmail,
  sendMfaRecoveryNotificationEmail,
  sendSuspiciousActivityEmail,
} from './email.ts';
import {
  clearSessionCookie,
  requireAuth,
  requireSuperAdmin,
  setNoStoreHeaders,
  setSessionCookie,
  verifyFreshMfaCode,
} from './middleware.ts';
import {
  categorySchema,
  createUrlSchema,
  emailSchema,
  inviteUserSchema,
  isUuid,
  neutralizeCsvCell,
  otpSchema,
  parseCsv,
  slugify,
  tagSchema,
  totpSchema,
  updateSettingsSchema,
  updateUrlSchema,
  updateUserSchema,
  validateSafeHttpUrl,
} from './validation.ts';

interface RawUrlRow {
  id: string;
  title: string;
  destination_url: string | null;
  normalized_url_hash: string;
  description: string;
  encrypted_payload: string | null;
  visibility: 'public' | 'private';
  category_id: string | null;
  is_favourite: boolean;
  status: 'active' | 'archived';
  created_by: string | null;
  created_at: string;
  updated_at: string;
  last_accessed_at: string | null;
  access_count: number;
}

function hydrateUrlRow(
  row: RawUrlRow,
  categoriesById: Map<string, string>,
  tagsByUrlId: Map<string, TagRecord[]>,
  usersById: Map<string, string>
): UrlRecord {
  let title = row.title;
  let destinationUrl = row.destination_url || '';
  let description = row.description || '';

  if (row.visibility === 'private' && row.encrypted_payload) {
    const decrypted = JSON.parse(decryptSecret(row.encrypted_payload, `url:${row.id}`)) as {
      title: string;
      destinationUrl: string;
      description: string;
    };
    title = decrypted.title;
    destinationUrl = decrypted.destinationUrl;
    description = decrypted.description || '';
  }

  return {
    id: row.id,
    title,
    destinationUrl,
    description,
    visibility: row.visibility,
    categoryId: row.category_id,
    categoryName: row.category_id ? categoriesById.get(row.category_id) ?? null : null,
    tags: tagsByUrlId.get(row.id) ?? [],
    isFavourite: Boolean(row.is_favourite),
    status: row.status,
    createdBy: row.created_by,
    createdByName: row.created_by ? usersById.get(row.created_by) ?? null : null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    lastAccessedAt: row.last_accessed_at,
    accessCount: row.access_count ?? 0,
  };
}

async function fetchHydratedRelations(rows: RawUrlRow[]) {
  const sb = getSupabase();
  const urlIds = rows.map((r) => r.id);
  const categoryIds = Array.from(new Set(rows.map((r) => r.category_id).filter(Boolean) as string[]));
  const userIds = Array.from(new Set(rows.map((r) => r.created_by).filter(Boolean) as string[]));

  const categoriesById = new Map<string, string>();
  const usersById = new Map<string, string>();
  const tagsByUrlId = new Map<string, TagRecord[]>();

  if (categoryIds.length > 0) {
    const { data: cats } = await sb.from('categories').select('id, name').in('id', categoryIds);
    for (const c of cats ?? []) categoriesById.set(c.id, c.name);
  }

  if (userIds.length > 0) {
    const { data: users } = await sb.from('users').select('id, full_name, email').in('id', userIds);
    for (const u of users ?? []) usersById.set(u.id, u.full_name || u.email);
  }

  if (urlIds.length > 0) {
    const { data: joinRows } = await sb
      .from('url_tags')
      .select('url_id, tags(id, name, slug, visibility, created_at)')
      .in('url_id', urlIds);

    type JoinedTag = {
      id: string;
      name: string;
      slug: string;
      visibility: 'public' | 'private';
      created_at: string;
    };
    for (const jr of (joinRows ?? []) as Array<{ url_id: string; tags: JoinedTag | JoinedTag[] | null }>) {
      const tagItems = Array.isArray(jr.tags) ? jr.tags : jr.tags ? [jr.tags] : [];
      for (const tag of tagItems) {
        const list = tagsByUrlId.get(jr.url_id) ?? [];
        list.push({
          id: tag.id,
          name: tag.name,
          slug: tag.slug,
          visibility: tag.visibility,
          createdAt: tag.created_at,
        });
        tagsByUrlId.set(jr.url_id, list);
      }
    }
  }

  return { categoriesById, usersById, tagsByUrlId };
}

async function syncUrlTags(
  urlId: string,
  tagNames: string[],
  visibility: 'public' | 'private',
  userId: string
): Promise<void> {
  const sb = getSupabase();
  await sb.from('url_tags').delete().eq('url_id', urlId);

  const uniqueNames = Array.from(new Set(tagNames.map((t) => t.trim()).filter(Boolean))).slice(0, 15);
  if (uniqueNames.length === 0) return;

  const tagIds: string[] = [];
  for (const name of uniqueNames) {
    const slug = slugify(name);
    const { data: existing } = await sb
      .from('tags')
      .select('id')
      .eq('slug', slug)
      .eq('visibility', visibility)
      .maybeSingle();

    if (existing?.id) {
      tagIds.push(existing.id);
    } else {
      const { data: inserted } = await sb
        .from('tags')
        .insert({ name, slug, visibility, created_by: userId })
        .select('id')
        .single();
      if (inserted?.id) tagIds.push(inserted.id);
    }
  }

  if (tagIds.length > 0) {
    await sb.from('url_tags').insert(tagIds.map((tagId) => ({ url_id: urlId, tag_id: tagId })));
  }
}

export function createApiRouter(): Router {
  const router = Router();

  // Health & setup readiness (exposes only missing var NAMES and format hints, never values)
  router.get('/health', async (_req: Request, res: Response) => {
    setNoStoreHeaders(res);
    let schemaReady = false;
    if (isSupabaseConfigured()) {
      try {
        const sb = getSupabase();
        const { error } = await sb.from('app_settings').select('key', { head: true, count: 'exact' });
        schemaReady = !error;
      } catch {
        schemaReady = false;
      }
    }
    res.json({
      ok: true,
      configured: isFullyConfigured(),
      supabaseReady: isSupabaseConfigured(),
      schemaReady,
      resendReady: isResendConfigured(),
      cryptoReady: isCryptoConfigured(),
      missingEnvVars: getMissingEnvVars(),
      configIssues: getConfigIssues(),
    });
  });

  // Current session info
  router.get('/auth/session', async (req: Request, res: Response) => {
    setNoStoreHeaders(res);
    const settings = await getAppSettings();
    const effectiveLoginMethod =
      settings.loginMethod === 'mfa_only' && (await hasAnyActiveMfaUser())
        ? 'mfa_only'
        : 'otp_and_mfa';
    res.json({
      configured: isFullyConfigured(),
      missingEnvVars: getMissingEnvVars(),
      configIssues: getConfigIssues(),
      authenticated: Boolean(req.sessionCtx),
      user: req.sessionCtx?.user ?? null,
      csrfToken: req.sessionCtx?.csrfToken ?? null,
      appName: settings.appName,
      allowCsvImport: settings.allowCsvImport,
      loginMethod: effectiveLoginMethod,
    });
  });

  // Helper guard when backend services aren't configured
  function ensureConfigured(res: Response): boolean {
    if (!isSupabaseConfigured()) {
      res.status(503).json({
        error: 'Database is not configured yet. Configure the required environment variables to enable live persistence.',
        code: 'NOT_CONFIGURED',
        missingEnvVars: getMissingEnvVars(),
      });
      return false;
    }
    return true;
  }

  // -------------------------------------------------------------------------
  // Authentication — Passwordless Email OTP via Resend
  // -------------------------------------------------------------------------
  router.post('/auth/request-otp', async (req: Request, res: Response) => {
    setNoStoreHeaders(res);
    if (!ensureConfigured(res)) return;
    if (!isResendConfigured()) {
      res.status(503).json({ error: 'Email service is not configured yet. Set RESEND_API_KEY and RESEND_FROM_EMAIL.' });
      return;
    }

    await ensureSuperAdminBootstrapped();
    void runOpportunisticCleanup();

    const preSettings = await getAppSettings();
    if (preSettings.loginMethod === 'mfa_only' && (await hasAnyActiveMfaUser())) {
      res.status(403).json({
        error: 'Email OTP sign-in is disabled. Sign in using your authenticator app code.',
      });
      return;
    }

    const parsed = emailSchema.safeParse(req.body?.email);
    if (!parsed.success) {
      res.status(400).json({ error: 'Enter a valid email address.' });
      return;
    }
    const email = parsed.data;
    const emailHashVal = hashEmail(email);

    // Rate limit by IP and email
    const ipLimit = await checkRateLimit(`otp:ip:${req.ipHash}`, 10, 600);
    if (!ipLimit.allowed) {
      res.status(429).json({
        error: `Too many sign-in requests. Please wait ${ipLimit.retryAfterSeconds} seconds.`,
      });
      return;
    }

    const settings = await getAppSettings();
    const cooldownLimit = await checkRateLimit(
      `otp:cooldown:${emailHashVal}`,
      1,
      settings.otpResendCooldownSeconds
    );
    if (!cooldownLimit.allowed) {
      res.status(429).json({
        error: `Please wait ${cooldownLimit.retryAfterSeconds} seconds before requesting another code.`,
      });
      return;
    }

    const emailHourlyLimit = await checkRateLimit(`otp:hour:${emailHashVal}`, 8, 3600);
    if (!emailHourlyLimit.allowed) {
      res.status(429).json({
        error: 'Too many codes requested for this email. Try again later.',
      });
      return;
    }

    const sb = getSupabase();
    const { data: user } = await sb
      .from('users')
      .select('id, email, status')
      .ilike('email', email)
      .maybeSingle();

    // Generic response to prevent email enumeration
    const genericResponse = {
      ok: true,
      message: 'If this email is registered as an active administrator, a 6-digit verification code has been sent.',
      cooldownSeconds: settings.otpResendCooldownSeconds,
    };

    if (!user || user.status !== 'active') {
      await writeAuditLog({
        actorEmail: email,
        action: 'auth.otp_request',
        resourceType: 'auth',
        result: 'denied',
        metadata: { reason: user ? 'account_disabled' : 'unregistered_email' },
        ipHash: req.ipHash,
      });
      res.json(genericResponse);
      return;
    }

    const otp = generateSixDigitOtp();
    const otpHashVal = hashOtp(email, otp);
    const expiresAt = new Date(Date.now() + settings.otpExpiryMinutes * 60 * 1000).toISOString();

    // Invalidate prior unused OTPs for this user before issuing a fresh one
    await sb
      .from('auth_otps')
      .update({ consumed_at: new Date().toISOString() })
      .eq('user_id', user.id)
      .is('consumed_at', null);

    const { error: insertError } = await sb.from('auth_otps').insert({
      user_id: user.id,
      email_hash: emailHashVal,
      otp_hash: otpHashVal,
      attempts: 0,
      max_attempts: 5,
      expires_at: expiresAt,
      request_ip_hash: req.ipHash,
    });

    if (insertError) {
      res.status(500).json({ error: 'Unable to initiate verification code.' });
      return;
    }

    const mailResult = await sendLoginOtpEmail({
      to: user.email,
      otp,
      expiryMinutes: settings.otpExpiryMinutes,
      appName: settings.appName,
    });

    if (!mailResult.ok) {
      await writeAuditLog({
        userId: user.id,
        actorEmail: user.email,
        action: 'auth.otp_request',
        resourceType: 'auth',
        result: 'failure',
        metadata: { reason: 'email_delivery_failed' },
        ipHash: req.ipHash,
      });
      res.status(502).json({ error: mailResult.error || 'Failed to send verification email.' });
      return;
    }

    await writeAuditLog({
      userId: user.id,
      actorEmail: user.email,
      action: 'auth.otp_request',
      resourceType: 'auth',
      result: 'success',
      ipHash: req.ipHash,
    });

    res.json(genericResponse);
  });

  router.post('/auth/verify-otp', async (req: Request, res: Response) => {
    setNoStoreHeaders(res);
    if (!ensureConfigured(res)) return;

    const emailParsed = emailSchema.safeParse(req.body?.email);
    const otpParsed = otpSchema.safeParse(req.body?.otp);
    if (!emailParsed.success || !otpParsed.success) {
      res.status(400).json({ error: 'Invalid email or verification code.' });
      return;
    }

    const email = emailParsed.data;
    const emailHashVal = hashEmail(email);

    const ipLimit = await checkRateLimit(`otp-verify:ip:${req.ipHash}`, 20, 600);
    if (!ipLimit.allowed) {
      res.status(429).json({ error: 'Too many verification attempts. Try again later.' });
      return;
    }

    const sb = getSupabase();
    const otpHashVal = hashOtp(email, otpParsed.data);

    const { data: rpcRows, error: rpcError } = await sb.rpc('verify_email_otp_atomic', {
      p_email_hash: emailHashVal,
      p_otp_hash: otpHashVal,
    });

    let outcome: { status: string; user_id: string | null } | null = null;

    if (!rpcError) {
      outcome = (Array.isArray(rpcRows) ? rpcRows[0] : rpcRows) as {
        status: string;
        user_id: string | null;
      } | null;
    } else if (rpcError.code === '42702') {
      // Safe fallback while the updated verify_email_otp_atomic migration (002) is pending.
      // Preserves single-use conditional consumption, expiry, max attempts, and constant-time match.
      const { data: otpRow } = await sb
        .from('auth_otps')
        .select('id, user_id, otp_hash, attempts, max_attempts, expires_at')
        .eq('email_hash', emailHashVal)
        .is('consumed_at', null)
        .order('created_at', { ascending: false })
        .limit(1)
        .maybeSingle();

      if (!otpRow) {
        outcome = { status: 'invalid', user_id: null };
      } else if (new Date(otpRow.expires_at).getTime() < Date.now()) {
        await sb
          .from('auth_otps')
          .update({ consumed_at: new Date().toISOString() })
          .eq('id', otpRow.id)
          .is('consumed_at', null);
        outcome = { status: 'expired', user_id: null };
      } else if (otpRow.attempts >= otpRow.max_attempts) {
        await sb
          .from('auth_otps')
          .update({ consumed_at: new Date().toISOString() })
          .eq('id', otpRow.id)
          .is('consumed_at', null);
        outcome = { status: 'locked', user_id: null };
      } else if (safeEqualHex(otpRow.otp_hash, otpHashVal)) {
        const nowIso = new Date().toISOString();
        const { data: claimed } = await sb
          .from('auth_otps')
          .update({ consumed_at: nowIso, attempts: otpRow.attempts + 1 })
          .eq('id', otpRow.id)
          .is('consumed_at', null)
          .select('id, user_id')
          .maybeSingle();

        if (claimed) {
          await sb
            .from('auth_otps')
            .update({ consumed_at: nowIso })
            .eq('user_id', claimed.user_id)
            .is('consumed_at', null)
            .neq('id', claimed.id);
          outcome = { status: 'verified', user_id: claimed.user_id };
        } else {
          outcome = { status: 'invalid', user_id: null };
        }
      } else {
        const nextAttempts = otpRow.attempts + 1;
        const shouldLock = nextAttempts >= otpRow.max_attempts;
        await sb
          .from('auth_otps')
          .update({
            attempts: nextAttempts,
            ...(shouldLock ? { consumed_at: new Date().toISOString() } : {}),
          })
          .eq('id', otpRow.id)
          .is('consumed_at', null);
        outcome = { status: shouldLock ? 'locked' : 'invalid', user_id: otpRow.user_id };
      }
    } else {
      console.error('OTP RPC verification failed:', rpcError.code || 'unknown');
      res.status(500).json({ error: 'Verification could not be completed.' });
      return;
    }

    if (!outcome || outcome.status !== 'verified' || !outcome.user_id) {
      const status = outcome?.status || 'invalid';
      await writeAuditLog({
        userId: outcome?.user_id ?? null,
        actorEmail: email,
        action: 'auth.login_failed',
        resourceType: 'auth',
        result: 'failure',
        metadata: { reason: status },
        ipHash: req.ipHash,
      });

      if (status === 'locked' && outcome?.user_id) {
        const settings = await getAppSettings();
        void sendSuspiciousActivityEmail({
          to: email,
          eventDescription: 'Multiple failed one-time sign-in verification attempts caused a temporary code lockout.',
          appName: settings.appName,
        });
      }

      res.status(401).json({ error: 'Invalid or expired verification code.' });
      return;
    }

    const { data: user } = await sb
      .from('users')
      .select('id, email, full_name, role, status')
      .eq('id', outcome.user_id)
      .maybeSingle();

    if (!user || user.status !== 'active') {
      res.status(401).json({ error: 'Invalid or expired verification code.' });
      return;
    }

    const settings = await getAppSettings();
    const rawToken = generateOpaqueToken(32);
    const tokenHash = hashSessionToken(rawToken);
    const csrfToken = generateOpaqueToken(24);
    const maxAgeSeconds = settings.sessionDurationHours * 3600;
    const expiresAt = new Date(Date.now() + maxAgeSeconds * 1000).toISOString();

    const { error: sessionError } = await sb.from('sessions').insert({
      user_id: user.id,
      token_hash: tokenHash,
      csrf_token: csrfToken,
      expires_at: expiresAt,
      user_agent: String(req.headers['user-agent'] || '').slice(0, 240),
      ip_hash: req.ipHash,
    });

    if (sessionError) {
      res.status(500).json({ error: 'Unable to create session.' });
      return;
    }

    await sb.from('users').update({ last_login_at: new Date().toISOString() }).eq('id', user.id);

    setSessionCookie(req, res, rawToken, maxAgeSeconds);

    await writeAuditLog({
      userId: user.id,
      actorEmail: user.email,
      action: 'auth.login_success',
      resourceType: 'session',
      result: 'success',
      ipHash: req.ipHash,
    });

    const [{ data: mfaRow }, { count: recoveryCount }] = await Promise.all([
      sb.from('mfa_credentials').select('is_enabled').eq('user_id', user.id).maybeSingle(),
      sb
        .from('mfa_recovery_codes')
        .select('id', { count: 'exact', head: true })
        .eq('user_id', user.id)
        .is('consumed_at', null),
    ]);

    res.json({
      ok: true,
      csrfToken,
      user: {
        id: user.id,
        email: user.email,
        fullName: user.full_name || user.email,
        role: user.role,
        status: user.status,
        mfaEnrolled: Boolean(mfaRow?.is_enabled),
        mfaUnlocked: false,
        mfaExpiresAt: null,
        mfaSessionMinutes: settings.mfaSessionMinutes,
        lastLoginAt: new Date().toISOString(),
        recoveryCodesRemaining: recoveryCount ?? 0,
      },
    });
  });

  router.post('/auth/logout', async (req: Request, res: Response) => {
    setNoStoreHeaders(res);
    if (req.sessionCtx && isSupabaseConfigured()) {
      const sb = getSupabase();
      await sb
        .from('sessions')
        .update({ revoked_at: new Date().toISOString(), mfa_expires_at: null })
        .eq('id', req.sessionCtx.sessionId);
      await writeAuditLog({
        userId: req.sessionCtx.user.id,
        actorEmail: req.sessionCtx.user.email,
        action: 'auth.logout',
        resourceType: 'session',
        resourceId: req.sessionCtx.sessionId,
        result: 'success',
        ipHash: req.ipHash,
      });
    }
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  // -------------------------------------------------------------------------
  // Direct MFA-Only Sign-In (enabled via Settings -> Login Preference)
  // -------------------------------------------------------------------------
  router.post('/auth/verify-mfa-login', async (req: Request, res: Response) => {
    setNoStoreHeaders(res);
    if (!ensureConfigured(res)) return;
    if (!isCryptoConfigured()) {
      res.status(503).json({ error: 'Encryption key is not configured on the server.' });
      return;
    }

    const settings = await getAppSettings();
    if (settings.loginMethod !== 'mfa_only' || !(await hasAnyActiveMfaUser())) {
      res.status(403).json({ error: 'MFA-only sign-in is not enabled.' });
      return;
    }

    const ipLimit = await checkRateLimit(`mfa-login:ip:${req.ipHash}`, 10, 600);
    if (!ipLimit.allowed) {
      res.status(429).json({
        error: `Too many sign-in attempts. Please wait ${ipLimit.retryAfterSeconds} seconds.`,
      });
      return;
    }

    const globalLimit = await checkRateLimit('mfa-login:global', 30, 600);
    if (!globalLimit.allowed) {
      res.status(429).json({
        error: 'Too many sign-in attempts right now. Please try again shortly.',
      });
      return;
    }

    const rawTotp = typeof req.body?.totpCode === 'string' ? req.body.totpCode.trim() : '';
    const rawRecovery = typeof req.body?.recoveryCode === 'string' ? req.body.recoveryCode.trim() : '';
    const useTotp = /^\d{6}$/.test(rawTotp);
    const useRecovery = !useTotp && rawRecovery.length >= 6;

    if (!useTotp && !useRecovery) {
      res.status(400).json({ error: 'Enter a valid 6-digit authenticator code or recovery code.' });
      return;
    }

    const sb = getSupabase();
    const { data: creds } = await sb
      .from('mfa_credentials')
      .select('user_id, encrypted_secret')
      .eq('is_enabled', true);

    if (!creds || creds.length === 0) {
      res.status(401).json({ error: 'Invalid or expired authenticator code.' });
      return;
    }

    const userIds = creds.map((c) => c.user_id);
    const { data: activeUsers } = await sb
      .from('users')
      .select('id, email, full_name, role, status')
      .in('id', userIds)
      .eq('status', 'active');

    const activeUserMap = new Map((activeUsers ?? []).map((u) => [u.id, u]));
    let matchedUser: {
      id: string;
      email: string;
      full_name: string;
      role: 'admin' | 'super_admin';
      status: 'active' | 'disabled';
    } | null = null;
    let method: 'totp' | 'recovery' = 'totp';

    if (useTotp) {
      const matches: Array<{ userId: string; step: number }> = [];
      for (const cred of creds) {
        if (!cred.encrypted_secret || !activeUserMap.has(cred.user_id)) continue;
        try {
          const secret = decryptSecret(cred.encrypted_secret, `mfa:${cred.user_id}`);
          const check = verifyTotpCode(secret, rawTotp, 1);
          if (check.valid && check.step !== null) {
            matches.push({ userId: cred.user_id, step: check.step });
          }
        } catch {
          // Skip unreadable credentials safely
        }
      }

      if (matches.length !== 1) {
        await writeAuditLog({
          action: 'auth.mfa_login_failed',
          resourceType: 'auth',
          result: 'failure',
          metadata: { reason: matches.length > 1 ? 'ambiguous_match' : 'invalid_code' },
          ipHash: req.ipHash,
        });
        res.status(401).json({
          error:
            matches.length > 1
              ? 'Wait for the next 30-second authenticator code and try again.'
              : 'Invalid or expired authenticator code.',
        });
        return;
      }

      const target = matches[0];
      const { data: advanced } = await sb.rpc('advance_totp_step', {
        p_user_id: target.userId,
        p_step: target.step,
      });

      if (!advanced) {
        await writeAuditLog({
          userId: target.userId,
          actorEmail: activeUserMap.get(target.userId)?.email ?? null,
          action: 'auth.mfa_login_failed',
          resourceType: 'auth',
          result: 'failure',
          metadata: { reason: 'replayed_code' },
          ipHash: req.ipHash,
        });
        res.status(401).json({ error: 'This code was already used. Wait for the next 30-second code.' });
        return;
      }

      matchedUser = activeUserMap.get(target.userId) ?? null;
      method = 'totp';
    } else {
      for (const cred of creds) {
        if (!activeUserMap.has(cred.user_id)) continue;
        const codeHash = hashRecoveryCode(cred.user_id, rawRecovery);
        const { data: consumed } = await sb.rpc('consume_recovery_code', {
          p_user_id: cred.user_id,
          p_code_hash: codeHash,
        });
        if (consumed) {
          matchedUser = activeUserMap.get(cred.user_id) ?? null;
          method = 'recovery';
          break;
        }
      }

      if (!matchedUser) {
        await writeAuditLog({
          action: 'auth.mfa_login_failed',
          resourceType: 'auth',
          result: 'failure',
          metadata: { reason: 'invalid_recovery_code' },
          ipHash: req.ipHash,
        });
        res.status(401).json({ error: 'Invalid or already used recovery code.' });
        return;
      }
    }

    if (!matchedUser) {
      res.status(401).json({ error: 'Invalid or expired authenticator code.' });
      return;
    }

    const rawToken = generateOpaqueToken(32);
    const tokenHash = hashSessionToken(rawToken);
    const csrfToken = generateOpaqueToken(24);
    const maxAgeSeconds = settings.sessionDurationHours * 3600;
    const expiresAt = new Date(Date.now() + maxAgeSeconds * 1000).toISOString();
    const mfaExpiresAt = new Date(Date.now() + settings.mfaSessionMinutes * 60 * 1000).toISOString();
    const nowIso = new Date().toISOString();

    const { error: sessionError } = await sb.from('sessions').insert({
      user_id: matchedUser.id,
      token_hash: tokenHash,
      csrf_token: csrfToken,
      mfa_verified_at: nowIso,
      mfa_expires_at: mfaExpiresAt,
      expires_at: expiresAt,
      user_agent: String(req.headers['user-agent'] || '').slice(0, 240),
      ip_hash: req.ipHash,
    });

    if (sessionError) {
      res.status(500).json({ error: 'Unable to create session.' });
      return;
    }

    await sb.from('users').update({ last_login_at: nowIso }).eq('id', matchedUser.id);
    setSessionCookie(req, res, rawToken, maxAgeSeconds);

    await writeAuditLog({
      userId: matchedUser.id,
      actorEmail: matchedUser.email,
      action: 'auth.mfa_login_success',
      resourceType: 'session',
      result: 'success',
      metadata: { method },
      ipHash: req.ipHash,
    });

    const { count: recoveryCount } = await sb
      .from('mfa_recovery_codes')
      .select('id', { count: 'exact', head: true })
      .eq('user_id', matchedUser.id)
      .is('consumed_at', null);

    res.json({
      ok: true,
      csrfToken,
      user: {
        id: matchedUser.id,
        email: matchedUser.email,
        fullName: matchedUser.full_name || matchedUser.email,
        role: matchedUser.role,
        status: matchedUser.status,
        mfaEnrolled: true,
        mfaUnlocked: true,
        mfaExpiresAt,
        mfaSessionMinutes: settings.mfaSessionMinutes,
        lastLoginAt: nowIso,
        recoveryCodesRemaining: recoveryCount ?? 0,
      },
    });
  });

  // -------------------------------------------------------------------------
  // TOTP MFA Setup, Verification, Lock, Recovery
  // -------------------------------------------------------------------------
  router.post('/mfa/setup', requireAuth, async (req: Request, res: Response) => {
    if (!isCryptoConfigured()) {
      res.status(503).json({ error: 'Encryption key is not configured on the server.' });
      return;
    }
    const ctx = req.sessionCtx!;
    if (ctx.user.mfaEnrolled) {
      res.status(409).json({ error: 'MFA is already enrolled. Contact a Super Admin to reset MFA.' });
      return;
    }
    const settings = await getAppSettings();
    const secret = generateTotpSecret();
    const otpauthUrl = buildOtpAuthUri(secret, ctx.user.email, settings.appName);
    const qrCodeDataUrl = await QRCode.toDataURL(otpauthUrl, {
      width: 240,
      margin: 2,
      errorCorrectionLevel: 'M',
      color: { dark: '#0f172a', light: '#ffffff' },
    });

    const encryptedPending = encryptSecret(secret, `mfa:${ctx.user.id}`);
    const sb = getSupabase();
    await sb.from('mfa_credentials').upsert(
      {
        user_id: ctx.user.id,
        pending_encrypted_secret: encryptedPending,
        is_enabled: false,
      },
      { onConflict: 'user_id' }
    );

    res.json({
      secret,
      otpauthUrl,
      qrCodeDataUrl,
    });
  });

  router.post('/mfa/enroll', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const parsed = totpSchema.safeParse(req.body?.code);
    if (!parsed.success) {
      res.status(400).json({ error: 'Enter the 6-digit code from your authenticator app.' });
      return;
    }

    const sb = getSupabase();
    const { data: cred } = await sb
      .from('mfa_credentials')
      .select('pending_encrypted_secret, is_enabled')
      .eq('user_id', ctx.user.id)
      .maybeSingle();

    if (cred?.is_enabled) {
      res.status(409).json({ error: 'MFA is already enrolled.' });
      return;
    }
    if (!cred?.pending_encrypted_secret) {
      res.status(400).json({ error: 'Start MFA setup first to generate a secret.' });
      return;
    }

    let secret: string;
    try {
      secret = decryptSecret(cred.pending_encrypted_secret, `mfa:${ctx.user.id}`);
    } catch {
      res.status(500).json({ error: 'Unable to validate setup secret.' });
      return;
    }

    const check = verifyTotpCode(secret, parsed.data, 1);
    if (!check.valid || check.step === null) {
      await writeAuditLog({
        userId: ctx.user.id,
        actorEmail: ctx.user.email,
        action: 'mfa.enroll_failed',
        resourceType: 'mfa',
        result: 'failure',
        ipHash: req.ipHash,
      });
      res.status(400).json({ error: 'Invalid verification code. Check your device clock and try again.' });
      return;
    }

    const recoveryCodes = generateRecoveryCodes(10);
    const settings = await getAppSettings();
    const mfaExpiresAt = new Date(Date.now() + settings.mfaSessionMinutes * 60 * 1000).toISOString();

    await sb
      .from('mfa_credentials')
      .update({
        encrypted_secret: cred.pending_encrypted_secret,
        pending_encrypted_secret: null,
        is_enabled: true,
        last_used_step: check.step,
        enrolled_at: new Date().toISOString(),
      })
      .eq('user_id', ctx.user.id);

    await sb.from('mfa_recovery_codes').delete().eq('user_id', ctx.user.id);
    await sb.from('mfa_recovery_codes').insert(
      recoveryCodes.map((code) => ({
        user_id: ctx.user.id,
        code_hash: hashRecoveryCode(ctx.user.id, code),
      }))
    );

    await sb
      .from('sessions')
      .update({
        mfa_verified_at: new Date().toISOString(),
        mfa_expires_at: mfaExpiresAt,
      })
      .eq('id', ctx.sessionId);

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'mfa.enrolled',
      resourceType: 'mfa',
      result: 'success',
      ipHash: req.ipHash,
    });

    void sendMfaEnrolledEmail({ to: ctx.user.email, appName: settings.appName });

    res.json({
      ok: true,
      recoveryCodes,
      mfaExpiresAt,
      mfaSessionMinutes: settings.mfaSessionMinutes,
    });
  });

  router.post('/mfa/unlock', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const rl = await checkRateLimit(`mfa:user:${ctx.user.id}`, 8, 300);
    if (!rl.allowed) {
      res.status(429).json({
        error: `Too many verification attempts. Wait ${rl.retryAfterSeconds} seconds.`,
      });
      return;
    }

    const result = await verifyFreshMfaCode(req, req.body?.totpCode, req.body?.recoveryCode, true);
    if (!result.ok) {
      res.status(401).json({ error: result.error });
      return;
    }

    const settings = await getAppSettings();
    const mfaExpiresAt = new Date(Date.now() + settings.mfaSessionMinutes * 60 * 1000).toISOString();
    const sb = getSupabase();
    await sb
      .from('sessions')
      .update({
        mfa_verified_at: new Date().toISOString(),
        mfa_expires_at: mfaExpiresAt,
      })
      .eq('id', ctx.sessionId);

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'mfa.vault_unlocked',
      resourceType: 'session',
      resourceId: ctx.sessionId,
      result: 'success',
      metadata: { method: result.method },
      ipHash: req.ipHash,
    });

    res.json({
      ok: true,
      mfaExpiresAt,
      mfaSessionMinutes: settings.mfaSessionMinutes,
      method: result.method,
    });
  });

  router.post('/mfa/lock', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const sb = getSupabase();
    await sb
      .from('sessions')
      .update({ mfa_expires_at: null })
      .eq('id', ctx.sessionId);

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'mfa.vault_locked',
      resourceType: 'session',
      resourceId: ctx.sessionId,
      result: 'success',
      ipHash: req.ipHash,
    });

    res.json({ ok: true });
  });

  router.post('/mfa/regenerate-recovery-codes', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const check = await verifyFreshMfaCode(req, req.body?.totpCode, undefined, false);
    if (!check.ok) {
      res.status(401).json({ error: check.error });
      return;
    }

    const recoveryCodes = generateRecoveryCodes(10);
    const sb = getSupabase();
    await sb.from('mfa_recovery_codes').delete().eq('user_id', ctx.user.id);
    await sb.from('mfa_recovery_codes').insert(
      recoveryCodes.map((code) => ({
        user_id: ctx.user.id,
        code_hash: hashRecoveryCode(ctx.user.id, code),
      }))
    );

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'mfa.recovery_codes_regenerated',
      resourceType: 'mfa',
      result: 'success',
      ipHash: req.ipHash,
    });

    res.json({ ok: true, recoveryCodes });
  });

  // -------------------------------------------------------------------------
  // Dashboard Summary (NEVER reveals private counts/activity when locked)
  // -------------------------------------------------------------------------
  router.get('/dashboard', async (req: Request, res: Response) => {
    const mfaUnlocked = Boolean(req.sessionCtx?.user.mfaUnlocked);
    if (req.sessionCtx || mfaUnlocked) setNoStoreHeaders(res);
    else res.setHeader('Cache-Control', 'public, max-age=30, stale-while-revalidate=60');

    if (!isSupabaseConfigured()) {
      res.json({
        totalUrls: 0,
        publicUrls: 0,
        privateUrls: mfaUnlocked ? 0 : null,
        favouriteUrls: 0,
        archivedUrls: 0,
        categoriesCount: 0,
        mfaUnlocked,
        mfaExpiresAt: null,
        recentlyAccessed: [],
        recentlyAdded: [],
        categories: [],
      });
      return;
    }

    try {
      const sb = getSupabase();
      const allowedVisibilities: Array<'public' | 'private'> = mfaUnlocked ? ['public', 'private'] : ['public'];

      const [
        { count: publicCount },
        privateCountResult,
        { count: favCount },
        { count: archivedCount },
        { data: catRows },
        { data: recentAddedRows },
        { data: recentAccessRows },
      ] = await Promise.all([
        sb
          .from('urls')
          .select('id', { count: 'exact', head: true })
          .eq('visibility', 'public')
          .eq('status', 'active'),
        mfaUnlocked
          ? sb
              .from('urls')
              .select('id', { count: 'exact', head: true })
              .eq('visibility', 'private')
              .eq('status', 'active')
          : Promise.resolve({ count: null }),
        sb
          .from('urls')
          .select('id', { count: 'exact', head: true })
          .in('visibility', allowedVisibilities)
          .eq('status', 'active')
          .eq('is_favourite', true),
        sb
          .from('urls')
          .select('id', { count: 'exact', head: true })
          .in('visibility', allowedVisibilities)
          .eq('status', 'archived'),
        sb
          .from('categories')
          .select('id, name, slug, description, visibility, created_at, updated_at')
          .in('visibility', allowedVisibilities)
          .order('name', { ascending: true }),
        sb
          .from('urls')
          .select('*')
          .in('visibility', allowedVisibilities)
          .eq('status', 'active')
          .order('created_at', { ascending: false })
          .limit(6),
        sb
          .from('urls')
          .select('*')
          .in('visibility', allowedVisibilities)
          .eq('status', 'active')
          .not('last_accessed_at', 'is', null)
          .order('last_accessed_at', { ascending: false })
          .limit(6),
      ]);

      const combinedRows = [...(recentAddedRows ?? []), ...(recentAccessRows ?? [])] as RawUrlRow[];
      const uniqueMap = new Map<string, RawUrlRow>();
      for (const r of combinedRows) uniqueMap.set(r.id, r);
      const { categoriesById, usersById, tagsByUrlId } = await fetchHydratedRelations(Array.from(uniqueMap.values()));

      const pub = publicCount ?? 0;
      const priv = mfaUnlocked ? privateCountResult.count ?? 0 : null;

      res.json({
        totalUrls: pub + (priv ?? 0),
        publicUrls: pub,
        privateUrls: priv,
        favouriteUrls: favCount ?? 0,
        archivedUrls: archivedCount ?? 0,
        categoriesCount: catRows?.length ?? 0,
        mfaUnlocked,
        mfaExpiresAt: mfaUnlocked ? req.sessionCtx?.user.mfaExpiresAt ?? null : null,
        recentlyAdded: ((recentAddedRows ?? []) as RawUrlRow[]).map((r) =>
          hydrateUrlRow(r, categoriesById, tagsByUrlId, usersById)
        ),
        recentlyAccessed: ((recentAccessRows ?? []) as RawUrlRow[]).map((r) =>
          hydrateUrlRow(r, categoriesById, tagsByUrlId, usersById)
        ),
        categories: (catRows ?? []).map((c) => ({
          id: c.id,
          name: c.name,
          slug: c.slug,
          description: c.description,
          visibility: c.visibility,
          createdAt: c.created_at,
          updatedAt: c.updated_at,
        })),
      });
    } catch {
      res.status(500).json({ error: 'Unable to load dashboard summary.' });
    }
  });

  // -------------------------------------------------------------------------
  // URLs Listing, Search, Filter, Sort, Pagination
  // -------------------------------------------------------------------------
  router.get('/urls', async (req: Request, res: Response) => {
    const mfaUnlocked = Boolean(req.sessionCtx?.user.mfaUnlocked);
    const scope = String(req.query.visibility || 'public');
    const status = req.query.status === 'archived' ? 'archived' : 'active';
    const favourite = req.query.favourite === 'true';
    const recent = req.query.recent === 'true';
    const categoryId = typeof req.query.categoryId === 'string' && isUuid(req.query.categoryId) ? req.query.categoryId : null;
    const tagSlug = typeof req.query.tag === 'string' ? slugify(req.query.tag) : null;
    const search = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const sort = String(req.query.sort || 'created_desc');
    const page = Math.max(1, Number(req.query.page) || 1);
    const pageSize = Math.min(100, Math.max(1, Number(req.query.pageSize) || 50));

    if (scope === 'private' || scope === 'all') {
      setNoStoreHeaders(res);
    }
    if (scope === 'private' && !mfaUnlocked) {
      res.status(403).json({
        error: 'Private Vault is locked. Verify your authenticator code to view private URLs.',
        code: req.sessionCtx?.user.mfaEnrolled ? 'MFA_LOCKED' : 'MFA_NOT_ENROLLED',
      });
      return;
    }

    if (!isSupabaseConfigured()) {
      res.json({ items: [], total: 0, page, pageSize });
      return;
    }

    try {
      const sb = getSupabase();
      const visibilities: Array<'public' | 'private'> =
        scope === 'private'
          ? ['private']
          : scope === 'all' && mfaUnlocked
            ? ['public', 'private']
            : ['public'];

      let query = sb
        .from('urls')
        .select('*')
        .in('visibility', visibilities)
        .eq('status', status);

      if (favourite) query = query.eq('is_favourite', true);
      if (categoryId) query = query.eq('category_id', categoryId);
      if (recent) query = query.not('last_accessed_at', 'is', null);

      if (visibilities.includes('public') && !visibilities.includes('private') && search) {
        // Server-side public search safe because public URLs are plaintext
        const safeQ = search.replace(/[%_,]/g, '');
        if (safeQ) {
          query = query.or(`title.ilike.%${safeQ}%,description.ilike.%${safeQ}%,destination_url.ilike.%${safeQ}%`);
        }
      }

      const { data: rows, error } = await query.order('created_at', { ascending: false }).limit(500);
      if (error) {
        res.status(500).json({ error: 'Unable to load URLs.' });
        return;
      }

      const rawRows = (rows ?? []) as RawUrlRow[];
      const { categoriesById, usersById, tagsByUrlId } = await fetchHydratedRelations(rawRows);
      let hydrated = rawRows.map((r) => hydrateUrlRow(r, categoriesById, tagsByUrlId, usersById));

      if (tagSlug) {
        hydrated = hydrated.filter((item) => item.tags.some((t) => t.slug === tagSlug));
      }

      if (search && visibilities.includes('private')) {
        // Private search happens in-memory on authenticated server only after MFA unlock
        hydrated = hydrated.filter(
          (item) =>
            item.title.toLowerCase().includes(search) ||
            item.description.toLowerCase().includes(search) ||
            item.destinationUrl.toLowerCase().includes(search) ||
            (item.categoryName?.toLowerCase().includes(search) ?? false) ||
            item.tags.some((t) => t.name.toLowerCase().includes(search))
        );
      } else if (search && !visibilities.includes('private')) {
        hydrated = hydrated.filter(
          (item) =>
            item.title.toLowerCase().includes(search) ||
            item.description.toLowerCase().includes(search) ||
            item.destinationUrl.toLowerCase().includes(search) ||
            (item.categoryName?.toLowerCase().includes(search) ?? false) ||
            item.tags.some((t) => t.name.toLowerCase().includes(search))
        );
      }

      hydrated.sort((a, b) => {
        switch (sort) {
          case 'title_asc':
            return a.title.localeCompare(b.title);
          case 'title_desc':
            return b.title.localeCompare(a.title);
          case 'recent_access':
            return (
              new Date(b.lastAccessedAt || 0).getTime() - new Date(a.lastAccessedAt || 0).getTime()
            );
          case 'favourites':
            if (a.isFavourite !== b.isFavourite) return a.isFavourite ? -1 : 1;
            return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
          case 'created_asc':
            return new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
          default:
            return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
        }
      });

      const total = hydrated.length;
      const start = (page - 1) * pageSize;
      const items = hydrated.slice(start, start + pageSize);

      if (visibilities.includes('private')) {
        setNoStoreHeaders(res);
      }

      res.json({ items, total, page, pageSize });
    } catch {
      res.status(500).json({ error: 'Unable to retrieve URLs.' });
    }
  });

  // Duplicate check
  router.post('/urls/check-duplicate', requireAuth, async (req: Request, res: Response) => {
    const rawUrl = String(req.body?.url || '');
    const visibility = req.body?.visibility === 'private' ? 'private' : 'public';
    const excludeId = typeof req.body?.excludeId === 'string' && isUuid(req.body.excludeId) ? req.body.excludeId : null;

    if (visibility === 'private' && !req.sessionCtx?.user.mfaUnlocked) {
      res.status(403).json({ error: 'Unlock Private Vault to check private duplicates.' });
      return;
    }

    let safe: string;
    try {
      safe = validateSafeHttpUrl(rawUrl);
    } catch {
      res.json({ duplicate: false });
      return;
    }

    const sb = getSupabase();
    const urlHash = hashNormalizedUrl(safe);
    let q = sb
      .from('urls')
      .select('id, visibility')
      .eq('visibility', visibility)
      .eq('normalized_url_hash', urlHash)
      .limit(1);
    if (excludeId) q = q.neq('id', excludeId);

    const { data } = await q;
    res.json({ duplicate: Boolean(data && data.length > 0), existingId: data?.[0]?.id ?? null });
  });

  // Create URL (Fresh MFA required if visibility === 'private')
  router.post('/urls', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const parsed = createUrlSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid URL payload.' });
      return;
    }
    const input = parsed.data;

    if (input.visibility === 'private') {
      if (!isCryptoConfigured()) {
        res.status(503).json({ error: 'ENCRYPTION_KEY is not configured for private URL storage.' });
        return;
      }
      if (!ctx.user.mfaUnlocked) {
        const mfaCheck = await verifyFreshMfaCode(req, input.totpCode, input.recoveryCode, true);
        if (!mfaCheck.ok) {
          res.status(403).json({ error: mfaCheck.error, code: 'MFA_LOCKED' });
          return;
        }
      }
    }

    const sb = getSupabase();
    const newId = crypto.randomUUID();
    const urlHash = hashNormalizedUrl(input.destinationUrl);

    const insertRecord: Record<string, unknown> = {
      id: newId,
      normalized_url_hash: urlHash,
      visibility: input.visibility,
      category_id: input.categoryId,
      is_favourite: input.isFavourite,
      status: input.status,
      created_by: ctx.user.id,
    };

    if (input.visibility === 'private') {
      insertRecord.title = '[Encrypted]';
      insertRecord.destination_url = null;
      insertRecord.description = '';
      insertRecord.encrypted_payload = encryptSecret(
        JSON.stringify({
          title: input.title,
          destinationUrl: input.destinationUrl,
          description: input.description,
        }),
        `url:${newId}`
      );
    } else {
      insertRecord.title = input.title;
      insertRecord.destination_url = input.destinationUrl;
      insertRecord.description = input.description;
      insertRecord.encrypted_payload = null;
    }

    const { data: created, error } = await sb.from('urls').insert(insertRecord).select('*').single();
    if (error || !created) {
      res.status(500).json({ error: 'Unable to save URL.' });
      return;
    }

    if (input.tags.length > 0) {
      await syncUrlTags(newId, input.tags, input.visibility, ctx.user.id);
    }

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: input.visibility === 'private' ? 'url.private_created' : 'url.public_created',
      resourceType: 'url',
      resourceId: newId,
      result: 'success',
      metadata: { visibility: input.visibility, status: input.status },
      ipHash: req.ipHash,
    });

    const { categoriesById, usersById, tagsByUrlId } = await fetchHydratedRelations([created as RawUrlRow]);
    res.status(201).json(hydrateUrlRow(created as RawUrlRow, categoriesById, tagsByUrlId, usersById));
  });

  // Update URL (Fresh MFA required for private URLs or ANY visibility change)
  router.patch('/urls/:id', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: 'Invalid URL ID.' });
      return;
    }

    const parsed = updateUrlSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid update payload.' });
      return;
    }
    const input = parsed.data;

    const sb = getSupabase();
    const { data: existingRaw } = await sb.from('urls').select('*').eq('id', id).maybeSingle();
    if (!existingRaw) {
      res.status(404).json({ error: 'URL not found.' });
      return;
    }
    const existing = existingRaw as RawUrlRow;
    const visibilityChanged = input.visibility !== undefined && input.visibility !== existing.visibility;
    const touchesPrivate = existing.visibility === 'private' || input.visibility === 'private';

    if ((touchesPrivate || visibilityChanged) && !ctx.user.mfaUnlocked) {
      const mfaCheck = await verifyFreshMfaCode(req, input.totpCode, input.recoveryCode, true);
      if (!mfaCheck.ok) {
        res.status(403).json({ error: mfaCheck.error, code: 'MFA_LOCKED' });
        return;
      }
    }

    let currentTitle = existing.title;
    let currentDest = existing.destination_url || '';
    let currentDesc = existing.description || '';
    if (existing.visibility === 'private' && existing.encrypted_payload) {
      const dec = JSON.parse(decryptSecret(existing.encrypted_payload, `url:${existing.id}`)) as {
        title: string;
        destinationUrl: string;
        description: string;
      };
      currentTitle = dec.title;
      currentDest = dec.destinationUrl;
      currentDesc = dec.description || '';
    }

    const nextTitle = input.title ?? currentTitle;
    const nextDest = input.destinationUrl ?? currentDest;
    const nextDesc = input.description ?? currentDesc;
    const nextVis = input.visibility ?? existing.visibility;
    const nextHash = hashNormalizedUrl(nextDest);

    const updatePayload: Record<string, unknown> = {
      visibility: nextVis,
      normalized_url_hash: nextHash,
    };

    if (input.categoryId !== undefined) updatePayload.category_id = input.categoryId;
    if (input.isFavourite !== undefined) updatePayload.is_favourite = input.isFavourite;
    if (input.status !== undefined) updatePayload.status = input.status;

    if (nextVis === 'private') {
      updatePayload.title = '[Encrypted]';
      updatePayload.destination_url = null;
      updatePayload.description = '';
      updatePayload.encrypted_payload = encryptSecret(
        JSON.stringify({ title: nextTitle, destinationUrl: nextDest, description: nextDesc }),
        `url:${id}`
      );
    } else {
      updatePayload.title = nextTitle;
      updatePayload.destination_url = nextDest;
      updatePayload.description = nextDesc;
      updatePayload.encrypted_payload = null;
    }

    const { data: updated, error } = await sb
      .from('urls')
      .update(updatePayload)
      .eq('id', id)
      .select('*')
      .single();

    if (error || !updated) {
      res.status(500).json({ error: 'Unable to update URL.' });
      return;
    }

    if (input.tags !== undefined) {
      await syncUrlTags(id, input.tags, nextVis, ctx.user.id);
    }

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: visibilityChanged ? 'url.visibility_changed' : nextVis === 'private' ? 'url.private_updated' : 'url.public_updated',
      resourceType: 'url',
      resourceId: id,
      result: 'success',
      metadata: {
        fromVisibility: existing.visibility,
        toVisibility: nextVis,
        visibilityChanged,
      },
      ipHash: req.ipHash,
    });

    const { categoriesById, usersById, tagsByUrlId } = await fetchHydratedRelations([updated as RawUrlRow]);
    res.json(hydrateUrlRow(updated as RawUrlRow, categoriesById, tagsByUrlId, usersById));
  });

  // Delete URL (Fresh MFA required for private URLs)
  router.delete('/urls/:id', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: 'Invalid URL ID.' });
      return;
    }

    const sb = getSupabase();
    const { data: existing } = await sb.from('urls').select('id, visibility').eq('id', id).maybeSingle();
    if (!existing) {
      res.status(404).json({ error: 'URL not found.' });
      return;
    }

    if (existing.visibility === 'private' && !ctx.user.mfaUnlocked) {
      const totpCode = String(req.body?.totpCode || req.headers['x-mfa-code'] || '');
      const recoveryCode = String(req.body?.recoveryCode || '');
      const mfaCheck = await verifyFreshMfaCode(req, totpCode, recoveryCode, true);
      if (!mfaCheck.ok) {
        res.status(403).json({ error: mfaCheck.error, code: 'MFA_LOCKED' });
        return;
      }
    }

    const { error } = await sb.from('urls').delete().eq('id', id);
    if (error) {
      res.status(500).json({ error: 'Unable to delete URL.' });
      return;
    }

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: existing.visibility === 'private' ? 'url.private_deleted' : 'url.public_deleted',
      resourceType: 'url',
      resourceId: id,
      result: 'success',
      metadata: { visibility: existing.visibility },
      ipHash: req.ipHash,
    });

    res.json({ ok: true });
  });

  // Track URL open access (and log private access)
  router.post('/urls/:id/access', async (req: Request, res: Response) => {
    const id = req.params.id;
    if (!isUuid(id) || !isSupabaseConfigured()) {
      res.status(400).json({ error: 'Invalid URL ID.' });
      return;
    }

    const sb = getSupabase();
    const { data: existing } = await sb.from('urls').select('id, visibility').eq('id', id).maybeSingle();
    if (!existing) {
      res.status(404).json({ error: 'URL not found.' });
      return;
    }

    if (existing.visibility === 'private') {
      setNoStoreHeaders(res);
      if (!req.sessionCtx?.user.mfaUnlocked) {
        res.status(403).json({ error: 'Private Vault is locked.' });
        return;
      }
    }

    const { data: stats } = await sb.rpc('increment_url_access', { p_url_id: id });
    const row = Array.isArray(stats) ? stats[0] : stats;

    if (existing.visibility === 'private' && req.sessionCtx) {
      await writeAuditLog({
        userId: req.sessionCtx.user.id,
        actorEmail: req.sessionCtx.user.email,
        action: 'url.private_accessed',
        resourceType: 'url',
        resourceId: id,
        result: 'success',
        metadata: { channel: req.body?.channel === 'copy' ? 'copy' : 'open' },
        ipHash: req.ipHash,
      });
    }

    res.json({
      ok: true,
      accessCount: row?.access_count ?? 1,
      lastAccessedAt: row?.last_accessed_at ?? new Date().toISOString(),
    });
  });

  // CSV Export (Admin for public; Login + active MFA for private)
  router.get('/urls/export/csv', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const scope = String(req.query.visibility || 'public');
    if ((scope === 'private' || scope === 'all') && !ctx.user.mfaUnlocked) {
      res.status(403).json({ error: 'Unlock Private Vault with MFA before exporting private URLs.' });
      return;
    }

    const sb = getSupabase();
    const visibilities: Array<'public' | 'private'> =
      scope === 'private' ? ['private'] : scope === 'all' ? ['public', 'private'] : ['public'];

    const { data: rows } = await sb
      .from('urls')
      .select('*')
      .in('visibility', visibilities)
      .order('created_at', { ascending: false })
      .limit(2000);

    const rawRows = (rows ?? []) as RawUrlRow[];
    const { categoriesById, usersById, tagsByUrlId } = await fetchHydratedRelations(rawRows);
    const hydrated = rawRows.map((r) => hydrateUrlRow(r, categoriesById, tagsByUrlId, usersById));

    const header = [
      'title',
      'destination_url',
      'description',
      'visibility',
      'category',
      'tags',
      'favourite',
      'status',
      'created_at',
      'access_count',
    ].join(',');

    const lines = hydrated.map((u) =>
      [
        neutralizeCsvCell(u.title),
        neutralizeCsvCell(u.destinationUrl),
        neutralizeCsvCell(u.description),
        neutralizeCsvCell(u.visibility),
        neutralizeCsvCell(u.categoryName || ''),
        neutralizeCsvCell(u.tags.map((t) => t.name).join(';')),
        neutralizeCsvCell(u.isFavourite ? 'yes' : 'no'),
        neutralizeCsvCell(u.status),
        neutralizeCsvCell(u.createdAt),
        neutralizeCsvCell(u.accessCount),
      ].join(',')
    );

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'url.csv_export',
      resourceType: 'url',
      result: 'success',
      metadata: { scope, count: hydrated.length },
      ipHash: req.ipHash,
    });

    setNoStoreHeaders(res);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="urlvault-${scope}.csv"`);
    res.send([header, ...lines].join('\n'));
  });

  // CSV Import (Admin for public; Fresh MFA required if any private row included)
  router.post('/urls/import/csv', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const settings = await getAppSettings();
    if (!settings.allowCsvImport) {
      res.status(403).json({ error: 'CSV import is disabled by administrator settings.' });
      return;
    }

    const csvText = String(req.body?.csv || '');
    const defaultVisibility: 'public' | 'private' = req.body?.visibility === 'private' ? 'private' : 'public';
    if (!csvText.trim() || csvText.length > 500_000) {
      res.status(400).json({ error: 'Provide a valid CSV file (max 500 KB).' });
      return;
    }

    const rows = parseCsv(csvText).slice(0, 200);
    if (rows.length === 0) {
      res.status(400).json({ error: 'No data rows found in CSV.' });
      return;
    }

    const hasPrivate =
      defaultVisibility === 'private' ||
      rows.some((r) => (r.visibility || '').toLowerCase() === 'private');

    if (hasPrivate && !ctx.user.mfaUnlocked) {
      const mfaCheck = await verifyFreshMfaCode(req, req.body?.totpCode, req.body?.recoveryCode, true);
      if (!mfaCheck.ok) {
        res.status(403).json({ error: mfaCheck.error, code: 'MFA_LOCKED' });
        return;
      }
    }

    const sb = getSupabase();
    let imported = 0;
    let skipped = 0;
    const errors: string[] = [];

    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      const title = (row.title || '').trim();
      const rawUrl = (row.destination_url || row.url || '').trim();
      const visibility: 'public' | 'private' =
        (row.visibility || defaultVisibility).toLowerCase() === 'private' ? 'private' : 'public';
      const description = (row.description || '').trim().slice(0, 1000);
      const isFav = ['yes', 'true', '1'].includes((row.favourite || row.favorite || '').toLowerCase());
      const status: 'active' | 'archived' = (row.status || '').toLowerCase() === 'archived' ? 'archived' : 'active';
      const tags = (row.tags || '')
        .split(/[;|]/)
        .map((t) => t.trim())
        .filter(Boolean);

      if (!title || !rawUrl) {
        skipped++;
        errors.push(`Row ${i + 2}: missing title or destination_url.`);
        continue;
      }

      let safeUrl: string;
      try {
        safeUrl = validateSafeHttpUrl(rawUrl);
      } catch (err) {
        skipped++;
        errors.push(`Row ${i + 2}: ${err instanceof Error ? err.message : 'invalid URL'}`);
        continue;
      }

      const urlHash = hashNormalizedUrl(safeUrl);
      const { data: dup } = await sb
        .from('urls')
        .select('id')
        .eq('visibility', visibility)
        .eq('normalized_url_hash', urlHash)
        .limit(1);

      if (dup && dup.length > 0) {
        skipped++;
        continue;
      }

      let categoryId: string | null = null;
      const catName = (row.category || '').trim();
      if (catName) {
        const slug = slugify(catName);
        const { data: existingCat } = await sb
          .from('categories')
          .select('id')
          .eq('slug', slug)
          .eq('visibility', visibility)
          .maybeSingle();
        if (existingCat?.id) {
          categoryId = existingCat.id;
        } else {
          const { data: newCat } = await sb
            .from('categories')
            .insert({ name: catName.slice(0, 64), slug, visibility, created_by: ctx.user.id })
            .select('id')
            .single();
          categoryId = newCat?.id ?? null;
        }
      }

      const newId = crypto.randomUUID();
      const record: Record<string, unknown> = {
        id: newId,
        normalized_url_hash: urlHash,
        visibility,
        category_id: categoryId,
        is_favourite: isFav,
        status,
        created_by: ctx.user.id,
      };
      if (visibility === 'private') {
        record.title = '[Encrypted]';
        record.destination_url = null;
        record.description = '';
        record.encrypted_payload = encryptSecret(
          JSON.stringify({ title: title.slice(0, 160), destinationUrl: safeUrl, description }),
          `url:${newId}`
        );
      } else {
        record.title = title.slice(0, 160);
        record.destination_url = safeUrl;
        record.description = description;
        record.encrypted_payload = null;
      }

      const { error } = await sb.from('urls').insert(record);
      if (error) {
        skipped++;
        continue;
      }
      if (tags.length > 0) {
        await syncUrlTags(newId, tags, visibility, ctx.user.id);
      }
      imported++;
    }

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'url.csv_import',
      resourceType: 'url',
      result: 'success',
      metadata: { imported, skipped, includedPrivate: hasPrivate },
      ipHash: req.ipHash,
    });

    res.json({ ok: true, imported, skipped, errors: errors.slice(0, 10) });
  });

  // -------------------------------------------------------------------------
  // Categories & Tags
  // -------------------------------------------------------------------------
  router.get('/categories', async (req: Request, res: Response) => {
    const mfaUnlocked = Boolean(req.sessionCtx?.user.mfaUnlocked);
    if (mfaUnlocked) setNoStoreHeaders(res);
    if (!isSupabaseConfigured()) {
      res.json([]);
      return;
    }

    const sb = getSupabase();
    const visibilities: Array<'public' | 'private'> = mfaUnlocked ? ['public', 'private'] : ['public'];
    const [{ data: cats }, { data: urlCounts }] = await Promise.all([
      sb
        .from('categories')
        .select('id, name, slug, description, visibility, created_at, updated_at')
        .in('visibility', visibilities)
        .order('name', { ascending: true }),
      sb.from('urls').select('category_id').in('visibility', visibilities).eq('status', 'active'),
    ]);

    const counts = new Map<string, number>();
    for (const row of urlCounts ?? []) {
      if (row.category_id) counts.set(row.category_id, (counts.get(row.category_id) ?? 0) + 1);
    }

    const result: CategoryRecord[] = (cats ?? []).map((c) => ({
      id: c.id,
      name: c.name,
      slug: c.slug,
      description: c.description,
      visibility: c.visibility,
      urlCount: counts.get(c.id) ?? 0,
      createdAt: c.created_at,
      updatedAt: c.updated_at,
    }));

    res.json(result);
  });

  router.post('/categories', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const parsed = categorySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid category.' });
      return;
    }
    if (parsed.data.visibility === 'private' && !ctx.user.mfaUnlocked) {
      res.status(403).json({ error: 'Unlock Private Vault to create private categories.' });
      return;
    }

    const sb = getSupabase();
    const slug = slugify(parsed.data.name);
    const { data, error } = await sb
      .from('categories')
      .insert({
        name: parsed.data.name,
        slug,
        description: parsed.data.description,
        visibility: parsed.data.visibility,
        created_by: ctx.user.id,
      })
      .select('*')
      .single();

    if (error || !data) {
      res.status(409).json({ error: 'Category already exists in this visibility scope.' });
      return;
    }

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'category.created',
      resourceType: 'category',
      resourceId: data.id,
      result: 'success',
      metadata: { visibility: data.visibility },
      ipHash: req.ipHash,
    });

    res.status(201).json({
      id: data.id,
      name: data.name,
      slug: data.slug,
      description: data.description,
      visibility: data.visibility,
      urlCount: 0,
      createdAt: data.created_at,
      updatedAt: data.updated_at,
    });
  });

  router.delete('/categories/:id', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: 'Invalid category ID.' });
      return;
    }
    const sb = getSupabase();
    const { data: existing } = await sb.from('categories').select('id, visibility').eq('id', id).maybeSingle();
    if (!existing) {
      res.status(404).json({ error: 'Category not found.' });
      return;
    }
    if (existing.visibility === 'private' && !ctx.user.mfaUnlocked) {
      res.status(403).json({ error: 'Unlock Private Vault to delete private categories.' });
      return;
    }

    await sb.from('categories').delete().eq('id', id);
    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'category.deleted',
      resourceType: 'category',
      resourceId: id,
      result: 'success',
      ipHash: req.ipHash,
    });
    res.json({ ok: true });
  });

  router.get('/tags', async (req: Request, res: Response) => {
    const mfaUnlocked = Boolean(req.sessionCtx?.user.mfaUnlocked);
    if (mfaUnlocked) setNoStoreHeaders(res);
    if (!isSupabaseConfigured()) {
      res.json([]);
      return;
    }
    const sb = getSupabase();
    const visibilities: Array<'public' | 'private'> = mfaUnlocked ? ['public', 'private'] : ['public'];
    const { data } = await sb
      .from('tags')
      .select('id, name, slug, visibility, created_at')
      .in('visibility', visibilities)
      .order('name', { ascending: true });

    res.json(
      (data ?? []).map((t) => ({
        id: t.id,
        name: t.name,
        slug: t.slug,
        visibility: t.visibility,
        createdAt: t.created_at,
      }))
    );
  });

  router.post('/tags', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const parsed = tagSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid tag.' });
      return;
    }
    if (parsed.data.visibility === 'private' && !ctx.user.mfaUnlocked) {
      res.status(403).json({ error: 'Unlock Private Vault to create private tags.' });
      return;
    }
    const sb = getSupabase();
    const slug = slugify(parsed.data.name);
    const { data, error } = await sb
      .from('tags')
      .insert({
        name: parsed.data.name,
        slug,
        visibility: parsed.data.visibility,
        created_by: ctx.user.id,
      })
      .select('*')
      .single();

    if (error || !data) {
      res.status(409).json({ error: 'Tag already exists in this visibility scope.' });
      return;
    }
    res.status(201).json({
      id: data.id,
      name: data.name,
      slug: data.slug,
      visibility: data.visibility,
      createdAt: data.created_at,
    });
  });

  // -------------------------------------------------------------------------
  // Audit Logs (Admin sees own/non-super-admin; Super Admin sees all)
  // Immutable / read-only
  // -------------------------------------------------------------------------
  router.get('/audit-logs', requireAuth, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const sb = getSupabase();
    const action = typeof req.query.action === 'string' ? req.query.action.trim() : '';
    const result = typeof req.query.result === 'string' ? req.query.result.trim() : '';
    const actor = typeof req.query.actor === 'string' ? req.query.actor.trim().toLowerCase() : '';
    const dateFrom = typeof req.query.from === 'string' ? req.query.from.trim() : '';
    const page = Math.max(1, Number(req.query.page) || 1);
    const pageSize = Math.min(100, Math.max(1, Number(req.query.pageSize) || 50));

    let query = sb
      .from('audit_logs')
      .select('id, user_id, actor_email, action, resource_type, resource_id, result, metadata, created_at', {
        count: 'exact',
      })
      .order('created_at', { ascending: false });

    if (ctx.user.role !== 'super_admin') {
      query = query.eq('user_id', ctx.user.id);
    }
    if (action) query = query.ilike('action', `%${action.replace(/[%_,]/g, '')}%`);
    if (result && ['success', 'failure', 'denied'].includes(result)) query = query.eq('result', result);
    if (actor && ctx.user.role === 'super_admin') query = query.ilike('actor_email', `%${actor.replace(/[%_,]/g, '')}%`);
    if (dateFrom) query = query.gte('created_at', dateFrom);

    const from = (page - 1) * pageSize;
    const { data, count, error } = await query.range(from, from + pageSize - 1);
    if (error) {
      res.status(500).json({ error: 'Unable to load audit logs.' });
      return;
    }

    res.json({
      items: (data ?? []).map((r) => ({
        id: r.id,
        userId: r.user_id,
        actorEmail: r.actor_email,
        action: r.action,
        resourceType: r.resource_type,
        resourceId: r.resource_id,
        result: r.result,
        metadata: r.metadata ?? {},
        createdAt: r.created_at,
      })),
      total: count ?? 0,
      page,
      pageSize,
    });
  });

  // -------------------------------------------------------------------------
  // User Management (Super Admin only)
  // -------------------------------------------------------------------------
  router.get('/users', requireSuperAdmin, async (_req: Request, res: Response) => {
    const sb = getSupabase();
    const [{ data: users }, { data: mfas }] = await Promise.all([
      sb
        .from('users')
        .select('id, email, full_name, role, status, last_login_at, created_at, updated_at')
        .order('created_at', { ascending: true }),
      sb.from('mfa_credentials').select('user_id, is_enabled'),
    ]);
    const mfaMap = new Map<string, boolean>((mfas ?? []).map((m) => [m.user_id, Boolean(m.is_enabled)]));

    res.json(
      (users ?? []).map((u) => ({
        id: u.id,
        email: u.email,
        fullName: u.full_name || u.email,
        role: u.role,
        status: u.status,
        mfaEnrolled: mfaMap.get(u.id) ?? false,
        lastLoginAt: u.last_login_at,
        createdAt: u.created_at,
        updatedAt: u.updated_at,
      }))
    );
  });

  router.post('/users', requireSuperAdmin, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const parsed = inviteUserSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid user details.' });
      return;
    }

    const sb = getSupabase();
    const { data: created, error } = await sb
      .from('users')
      .insert({
        email: parsed.data.email,
        full_name: parsed.data.fullName,
        role: parsed.data.role,
        status: 'active',
        invited_by: ctx.user.id,
      })
      .select('*')
      .single();

    if (error || !created) {
      res.status(409).json({ error: 'An administrator with this email already exists.' });
      return;
    }

    const settings = await getAppSettings();
    if (isResendConfigured()) {
      void sendAdminInvitationEmail({
        to: created.email,
        fullName: created.full_name,
        role: created.role,
        invitedBy: ctx.user.fullName,
        appName: settings.appName,
      });
    }

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'admin.created',
      resourceType: 'user',
      resourceId: created.id,
      result: 'success',
      metadata: { role: created.role },
      ipHash: req.ipHash,
    });

    res.status(201).json({
      id: created.id,
      email: created.email,
      fullName: created.full_name,
      role: created.role,
      status: created.status,
      mfaEnrolled: false,
      lastLoginAt: null,
      createdAt: created.created_at,
      updatedAt: created.updated_at,
    });
  });

  router.patch('/users/:id', requireSuperAdmin, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }
    const parsed = updateUserSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid user update.' });
      return;
    }
    if (id === ctx.user.id && parsed.data.status === 'disabled') {
      res.status(400).json({ error: 'You cannot disable your own account.' });
      return;
    }

    const sb = getSupabase();
    const updateData: Record<string, unknown> = {};
    if (parsed.data.fullName !== undefined) updateData.full_name = parsed.data.fullName;
    if (parsed.data.role !== undefined) updateData.role = parsed.data.role;
    if (parsed.data.status !== undefined) updateData.status = parsed.data.status;

    const { data: updated, error } = await sb
      .from('users')
      .update(updateData)
      .eq('id', id)
      .select('*')
      .single();

    if (error || !updated) {
      res.status(404).json({ error: 'Administrator not found.' });
      return;
    }

    if (parsed.data.status === 'disabled') {
      await sb.from('sessions').update({ revoked_at: new Date().toISOString() }).eq('user_id', id);
      const settings = await getAppSettings();
      if (isResendConfigured()) {
        void sendAccountDisabledEmail({ to: updated.email, appName: settings.appName });
      }
    }

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: parsed.data.status === 'disabled' ? 'admin.disabled' : 'admin.updated',
      resourceType: 'user',
      resourceId: id,
      result: 'success',
      metadata: { role: updated.role, status: updated.status },
      ipHash: req.ipHash,
    });

    res.json({ ok: true });
  });

  router.post('/users/:id/reset-mfa', requireSuperAdmin, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }

    const sb = getSupabase();
    const { data: target } = await sb.from('users').select('id, email').eq('id', id).maybeSingle();
    if (!target) {
      res.status(404).json({ error: 'Administrator not found.' });
      return;
    }

    await sb
      .from('mfa_credentials')
      .upsert(
        {
          user_id: id,
          encrypted_secret: null,
          pending_encrypted_secret: null,
          is_enabled: false,
          last_used_step: null,
          recovery_reset_at: new Date().toISOString(),
        },
        { onConflict: 'user_id' }
      );
    await sb.from('mfa_recovery_codes').delete().eq('user_id', id);
    await sb.from('sessions').update({ revoked_at: new Date().toISOString(), mfa_expires_at: null }).eq('user_id', id);

    const settings = await getAppSettings();
    if (isResendConfigured()) {
      void sendMfaRecoveryNotificationEmail({
        to: target.email,
        initiatedBy: ctx.user.email,
        appName: settings.appName,
      });
    }

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'mfa.recovery_initiated',
      resourceType: 'user',
      resourceId: id,
      result: 'success',
      ipHash: req.ipHash,
    });

    res.json({ ok: true });
  });

  router.delete('/users/:id', requireSuperAdmin, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const id = req.params.id;
    if (!isUuid(id)) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }
    if (id === ctx.user.id) {
      res.status(400).json({ error: 'You cannot delete your own account.' });
      return;
    }

    const sb = getSupabase();
    const { error } = await sb.from('users').delete().eq('id', id);
    if (error) {
      res.status(500).json({ error: 'Unable to remove administrator.' });
      return;
    }

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'admin.removed',
      resourceType: 'user',
      resourceId: id,
      result: 'success',
      ipHash: req.ipHash,
    });

    res.json({ ok: true });
  });

  // -------------------------------------------------------------------------
  // Settings (Super Admin managed)
  // -------------------------------------------------------------------------
  router.get('/settings', requireAuth, async (_req: Request, res: Response) => {
    const settings = await getAppSettings();
    res.json(settings);
  });

  router.patch('/settings', requireSuperAdmin, async (req: Request, res: Response) => {
    const ctx = req.sessionCtx!;
    const parsed = updateSettingsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid settings values.' });
      return;
    }

    const sb = getSupabase();
    const mapping: Record<string, unknown> = {};
    if (parsed.data.appName !== undefined) mapping.app_name = parsed.data.appName;
    if (parsed.data.mfaSessionMinutes !== undefined) mapping.mfa_session_minutes = parsed.data.mfaSessionMinutes;
    if (parsed.data.otpExpiryMinutes !== undefined) mapping.otp_expiry_minutes = parsed.data.otpExpiryMinutes;
    if (parsed.data.otpResendCooldownSeconds !== undefined) {
      mapping.otp_resend_cooldown_seconds = parsed.data.otpResendCooldownSeconds;
    }
    if (parsed.data.sessionDurationHours !== undefined) {
      mapping.session_duration_hours = parsed.data.sessionDurationHours;
    }
    if (parsed.data.allowCsvImport !== undefined) mapping.allow_csv_import = parsed.data.allowCsvImport;
    if (parsed.data.loginMethod !== undefined) {
      if (parsed.data.loginMethod === 'mfa_only' && !(await hasAnyActiveMfaUser())) {
        res.status(400).json({
          error: 'Enroll authenticator MFA on at least one active administrator before switching to MFA-only login.',
        });
        return;
      }
      mapping.login_method = parsed.data.loginMethod;
    }

    for (const [key, value] of Object.entries(mapping)) {
      await sb.from('app_settings').upsert(
        { key, value, updated_by: ctx.user.id, updated_at: new Date().toISOString() },
        { onConflict: 'key' }
      );
    }

    await writeAuditLog({
      userId: ctx.user.id,
      actorEmail: ctx.user.email,
      action: 'settings.updated',
      resourceType: 'app_settings',
      result: 'success',
      metadata: { updatedKeys: Object.keys(mapping).join(',') },
      ipHash: req.ipHash,
    });

    res.json(await getAppSettings());
  });

  return router;
}
